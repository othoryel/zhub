import ast
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
from PySide6.QtWidgets import QApplication

from zapret_hub import app as ui, i18n, icons, theme, zapret_config


STATE_V8 = {
    'installed': True,
    'api_version': 8,
    'platform': 'windows',
    'capabilities': {'zapret': True, 'vpn': False},
    'mode': 'zapret',
    'zapret_active': True,
    'busy': '',
    'auto': True,
    'auto_strategy': True,
    'check_interval_minutes': 30,
    'next_check': 9999999999,
    'favorites': [],
    'favorite_services': ['youtube'],
    'notifications': True,
    'simple_mode': True,
    'undo_available': True,
    'strategy': 'one',
    'strategies': [
        {'id': 'one', 'name': 'Original', 'custom': False},
        {'id': 'custom-fast', 'name': 'Custom Fast', 'custom': True},
    ],
    'catalog': [
        {'id': 'youtube', 'name': 'YouTube', 'checks': ['https://www.youtube.com/generate_204']},
        {'id': 'discord', 'name': 'Discord', 'checks': ['https://discord.com/']},
    ],
    'services': ['youtube', 'discord'],
    'profiles': [{'id': 'vpn1', 'name': 'Example', 'kind': 'vless'}],
    'rules': [],
    'history': [],
    'custom_domains': ['example.org'],
    'winws_info': {
        'running': True,
        'mode': 'subprocess',
        'pid': 4242,
        'winws_path': r'C:\Program Files\zhub\zapret\bin\winws.exe',
        'windivert_found': True,
        'is_admin': True,
        'service_installed': False,
        'config_exists': True,
        'hostlist_exists': True,
        'last_error': '',
    },
    'results': {
        'youtube': [
            {
                'url': 'YouTube video CDN',
                'ok': True,
                'code': 200,
                'ms': 142.0,
                'dns_ms': 12.0,
                'connect_ms': 28.0,
                'tls_ms': 65.0,
                'ttfb_ms': 110.0,
                'speed_kbps': 1850.5,
                'reason': 'ok',
            }
        ],
        'discord': [
            {
                'url': 'https://discord.com/',
                'ok': False,
                'code': 0,
                'ms': 420.0,
                'reason': 'tls_dpi',
            }
        ],
    },
}


class UIV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = QSettings(str(Path(self.temp.name) / 'zhub.ini'), QSettings.IniFormat)
        self.settings.clear()
        self.settings.sync()
        self.p_settings = patch.object(ui, 'QSettings', return_value=self.settings)
        self.p_rpc = patch.object(ui, 'rpc', return_value=dict(STATE_V8))
        self.p_apps = patch.object(ui, 'installed_apps', return_value=[
            {'id': 'chrome', 'name': 'Chrome', 'process': r'C:\Program Files\Google\Chrome\chrome.exe',
             'targets': [r'C:\Program Files\Google\Chrome\chrome.exe'], 'icon': '', 'reason': ''},
        ])
        self.p_settings.start()
        self.p_rpc.start()
        self.p_apps.start()
        self.w = ui.Window()
        self.w.timer.stop()
        for t in list(self.w.tasks):
            t.wait()
        self.qt.processEvents()
        self.w.render(dict(STATE_V8))
        self.requests = []
        self.w.call = lambda op, **kw: self.requests.append((op, kw))

    def tearDown(self):
        self.w.timer.stop()
        self.w.power._animation_timer.stop()
        self.w.weather_layer.timer.stop()
        self.w.tray.hide()
        self.w.hide()
        self.w.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.qt.processEvents()
        self.p_apps.stop()
        self.p_rpc.stop()
        self.p_settings.stop()
        self.temp.cleanup()

    def test_automated_i18n_key_coverage_gate(self):
        """Every literal translation key referenced in app.py must exist in all 5 languages."""
        src = Path(ui.__file__).read_text(encoding='utf-8')
        tree = ast.parse(src)
        referenced: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == 't' and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    referenced.add(node.args[0].value)
                elif node.func.attr == 'tr' and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    referenced.add(node.args[0].value)
                elif node.func.attr == 'page' and len(node.args) >= 2:
                    for arg in node.args[:2]:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            referenced.add(arg.value)
        for key, _icon in ui.NAV_ITEMS:
            referenced.add(key)
        for _mins, key in ui.INTERVAL_PRESETS:
            referenced.add(key)

        catalog_keys = i18n.all_keys()
        missing = sorted(referenced - catalog_keys)
        self.assertEqual(missing, [], f'Missing i18n keys referenced in app.py: {missing}')
        for lang in i18n.SUPPORTED_LANGUAGES:
            for key in referenced:
                val = i18n.tr(key, lang)
                self.assertTrue(val and val != key, f'Untranslated key {key} in {lang}')

    def test_automated_icon_name_coverage_gate(self):
        """Every icon name referenced in app.py must exist in icons.ICON_NAMES."""
        src = Path(ui.__file__).read_text(encoding='utf-8')
        tree = ast.parse(src)
        used: set[str] = {icon_name for _key, icon_name in ui.NAV_ITEMS}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in ('render_icon', 'render_pixmap') and node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        used.add(arg.value)
        self.assertTrue(used)
        unknown = sorted(used - set(icons.ICON_NAMES))
        self.assertEqual(unknown, [], f'Unknown icon names in app.py: {unknown}')

    def test_live_language_switching_across_all_five_languages(self):
        expected_home_titles = [
            ('en', 'Connection'),
            ('uk', 'Підключення'),
            ('de', 'Verbindung'),
            ('es', 'Conexión'),
            ('ru', 'Подключение'),
        ]
        for code, expected in expected_home_titles:
            idx = self.w.language_combo.findData(code)
            self.assertGreaterEqual(idx, 0)
            self.w.language_combo.setCurrentIndex(idx)
            self.assertEqual(self.w.lang, code)
            self.assertEqual(self.settings.value('ui/language'), code)
            self.assertEqual(self.w.nav.item(0).text(), expected)
            self.assertEqual(self.w.power._connect_label, i18n.tr('home.power.connect', code))

    def test_dynamic_dark_light_and_accent_switching(self):
        # Switch to light mode
        light_idx = self.w.theme_mode_combo.findData('light')
        self.w.theme_mode_combo.setCurrentIndex(light_idx)
        self.assertEqual(self.w.palette.mode, 'light')
        self.assertEqual(self.w.power.palette.mode, 'light')
        self.assertEqual(self.settings.value('ui/theme_mode'), 'light')

        # Switch to dark mode
        dark_idx = self.w.theme_mode_combo.findData('dark')
        self.w.theme_mode_combo.setCurrentIndex(dark_idx)
        self.assertEqual(self.w.palette.mode, 'dark')
        self.assertEqual(self.w.power.palette.mode, 'dark')

        # Click a curated swatch (Emerald #10b981)
        emerald_btn = next(btn for btn, name, _h in self.w._accent_swatch_buttons if name == 'Emerald')
        emerald_btn.click()
        self.assertEqual(self.w.accent_source_pref, 'custom')
        self.assertEqual(self.w.palette.accent, '#10b981')
        self.assertEqual(self.w.power.palette.accent, '#10b981')
        self.assertEqual(self.settings.value('ui/custom_accent'), '#10b981')

        # Refresh back to system accent
        fake_det = theme.DetectedTheme(mode='dark', accent='#0ea5e9', source='ryoku', source_label='Ryoku')
        with patch.object(theme, 'detect_system_theme', return_value=fake_det):
            self.w.refresh_system_accent()
        self.assertEqual(self.w.accent_source_pref, 'auto')
        self.assertEqual(self.w.palette.accent, '#0ea5e9')
        self.assertIn('Ryoku', self.w.accent_detected_label.text())

    def test_configurable_interval_ui_and_enriched_service_tooltip(self):
        # State loaded with 30m
        self.assertEqual(self.w.interval_minutes.value(), 30)
        self.assertEqual(self.w.interval_preset.currentData(), 30)
        self.assertIn('30', self.w.schedule_pill.text())

        # Disabling auto disables interval widgets
        self.w.auto.setChecked(False)
        self.assertFalse(self.w.interval_preset.isEnabled())
        self.assertFalse(self.w.interval_minutes.isEnabled())
        self.w.auto.setChecked(True)
        self.assertTrue(self.w.interval_preset.isEnabled())

        # Selecting 2h preset syncs spinbox to 120
        idx_2h = self.w.interval_preset.findData(120)
        self.w.interval_preset.setCurrentIndex(idx_2h)
        self.assertEqual(self.w.interval_minutes.value(), 120)

        # Custom spin value switches preset combo to Custom (None)
        self.w.interval_minutes.setValue(45)
        self.assertIsNone(self.w.interval_preset.currentData())

        # Save services on API v8 includes check_interval_minutes
        self.w.save_services()
        self.assertEqual(self.requests[-1][0], 'settings')
        self.assertEqual(self.requests[-1][1]['check_interval_minutes'], 45)

        # On API v7, save_services omits check_interval_minutes
        self.w.state['api_version'] = 7
        self.w.save_services()
        self.assertNotIn('check_interval_minutes', self.requests[-1][1])

        # Tooltip has translated reason, timings, and YouTube speed
        yt_tip = self.w.services.item(0, 4).toolTip()
        self.assertIn('1850.5 KB/s', yt_tip)
        self.assertIn('DNS 12', yt_tip)
        dc_tip = self.w.services.item(1, 4).toolTip()
        self.assertIn(i18n.tr('reason.tls_dpi', 'ru'), dc_tip)

        # Quick scan button triggers failover(..., quick=True)
        self.w.quick_scan_button.click()
        self.assertEqual(self.requests[-1], ('failover', {'force': True, 'quick': True}))

    def test_zapret_configurator_editing_preview_and_save(self):
        # Nav row 6 is always visible even in simple mode
        self.assertFalse(self.w.nav.item(6).isHidden())
        self.w.nav.setCurrentRow(6)
        self.qt.processEvents()

        initial_count = len(self.w._zapret_cfg.rules)
        self.w.add_zapret_rule()
        self.assertEqual(len(self.w._zapret_cfg.rules), initial_count + 1)

        # Edit selected rule and verify live Linux + Windows preview updates
        self.w.ed_ports.setText('443,8443')
        self.w.ed_desync.setCurrentText('fake,multisplit')
        self.w.ed_fooling.setCurrentText('badseq')
        self.w.ed_repeats.setValue(4)
        self.assertIn('--filter-tcp=443,8443', self.w.zapret_linux_preview.toPlainText())
        self.assertIn('--dpi-desync-repeats=4', self.w.zapret_linux_preview.toPlainText())
        self.assertIn('winws.exe', self.w.zapret_win_preview.toPlainText())
        self.assertIn('--filter-tcp=443,8443', self.w.zapret_win_preview.toPlainText())

        # Duplicate, move up, delete
        self.w.duplicate_zapret_rule()
        self.assertEqual(len(self.w._zapret_cfg.rules), initial_count + 2)
        self.w.move_zapret_rule(-1)
        self.w.delete_zapret_rule()
        self.assertEqual(len(self.w._zapret_cfg.rules), initial_count + 1)

        # Domains validation counter
        self.w.zapret_custom_domains.setPlainText('example.com\nnot a domain!!\nopenai.com')
        self.assertIn('2', self.w.custom_domains_count.text())
        self.assertIn('1', self.w.custom_domains_count.text())

        # Fix invalid line and save config via RPC
        self.w.zapret_custom_domains.setPlainText('example.com\nopenai.com')
        self.w.zapret_exclude_domains.setPlainText('gosuslugi.ru')
        self.w.save_zapret_config()
        self.assertEqual(self.requests[-1][0], 'zapret_config_save')
        self.assertEqual(self.requests[-1][1]['custom_domains'], ['example.com', 'openai.com'])
        self.assertEqual(self.requests[-1][1]['exclude_domains'], ['gosuslugi.ru'])
        self.assertTrue(self.requests[-1][1]['apply'])

        # Save as custom strategy
        with patch.object(ui.QInputDialog, 'getText', return_value=('My Custom Preset', True)):
            self.w.save_zapret_as_strategy()
        self.assertEqual(self.requests[-1][0], 'zapret_strategy_save')
        self.assertEqual(self.requests[-1][1]['name'], 'my-custom-preset')

    def test_windows_process_path_and_readonly_runtime_info(self):
        self.w.apps_table.cellWidget(0, 1).setCurrentIndex(1)
        rules = self.w.collect_rules()
        self.assertEqual(rules, [{'process': r'C:\Program Files\Google\Chrome\chrome.exe', 'route': 'vpn'}])
        # Nav & rail have no horizontal scrollbars
        self.assertEqual(self.w.nav.horizontalScrollBarPolicy(), Qt.ScrollBarAlwaysOff)
        self.assertEqual(self.w.favorite_services_list.horizontalScrollBarPolicy(), Qt.ScrollBarAlwaysOff)
        # Runtime info on Windows is strictly read-only QLabel (no editable QLineEdit for winws_path)
        if ui.platform_compat.IS_WINDOWS:
            self.assertIsInstance(self.w.runtime_winws_val, ui.QLabel)
            self.assertIn('winws.exe', self.w.runtime_winws_val.text())


if __name__ == '__main__':
    unittest.main()

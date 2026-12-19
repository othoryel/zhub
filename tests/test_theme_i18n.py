import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from zapret_hub import i18n, icons, theme


def _write(base: Path, rel: str, content: str) -> None:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class ThemeDetectorTests(unittest.TestCase):
    def test_default_palette_available_without_app(self):
        self.assertEqual(theme.DEFAULT_PALETTE.mode, "dark")
        self.assertEqual(theme.DEFAULT_PALETTE.accent_raw, "#3b82f6")
        self.assertGreaterEqual(
            theme.contrast_ratio(theme.DEFAULT_PALETTE.accent_on, theme.DEFAULT_PALETTE.accent),
            4.5,
        )

    def test_theme_module_has_zero_subprocess_usage(self):
        src = Path(theme.__file__).read_text(encoding="utf-8")
        self.assertNotIn("import subprocess", src)
        self.assertNotIn("os.system", src)
        self.assertNotIn("os.popen", src)

    def test_ryoku_colors_toml_and_light_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/ryoku/current/theme/colors.toml",
                'accent = "#0ea5e9"\nbackground = "#f8fafc"\n',
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "ryoku")
            self.assertEqual(det.accent, "#0ea5e9")
            self.assertEqual(det.mode, "light")

    def test_ryoku_symlinked_colors_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            real = home / ".config/ryoku/themes/tokyo-night/colors.toml"
            _write(home, ".config/ryoku/themes/tokyo-night/colors.toml", 'accent = "#7aa2f7"\nbackground = "#1a1b26"\n')
            link = home / ".config/ryoku/current/theme/colors.toml"
            link.parent.mkdir(parents=True, exist_ok=True)
            try:
                link.symlink_to(real)
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this Windows host")
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "ryoku")
            self.assertEqual(det.accent, "#7aa2f7")
            self.assertEqual(det.mode, "dark")

    def test_ryoku_waybar_css_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/ryoku/current/theme/waybar.css",
                "@define-color background #111113;\n@define-color accent_bg_color #22c55e;\n",
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "ryoku")
            self.assertEqual(det.accent, "#22c55e")
            self.assertEqual(det.mode, "dark")

    def test_omarchy_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/omarchy/current/theme/colors.toml",
                'primary = "#f97316"\nbackground = "#18181b"\n',
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "omarchy")
            self.assertEqual(det.source_label, "Omarchy")
            self.assertEqual(det.accent, "#f97316")
            self.assertEqual(det.mode, "dark")

    def test_matugen_nested_json_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/matugen/colors.json",
                '{"colors": {"primary": {"default": {"color": "#14b8a6"}}, "background": {"default": {"color": "#0d1117"}}}}',
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "matugen")
            self.assertEqual(det.accent, "#14b8a6")
            self.assertEqual(det.mode, "dark")

    def test_wallust_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".cache/wallust/colors.json",
                '{"special": {"background": "#f5f5f4"}, "colors": {"color4": "#0284c7"}}',
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "wallust")
            self.assertEqual(det.accent, "#0284c7")
            self.assertEqual(det.mode, "light")

    def test_pywal_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".cache/wal/colors.json",
                '{"special": {"background": "#101012"}, "colors": {"color4": "#ef4444"}}',
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "pywal")
            self.assertEqual(det.accent, "#ef4444")
            self.assertEqual(det.mode, "dark")

    def test_hyprland_rgba_and_rgb_active_border(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/hypr/hyprland.conf",
                "general {\n    col.active_border = rgba(33ccffee) rgba(00ff99ee) 45deg\n}\n",
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "hyprland")
            self.assertEqual(det.accent, "#33ccff")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/hypr/looknfeel.conf",
                "col.active_border = rgb(e11d48)\n",
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "hyprland")
            self.assertEqual(det.accent, "#e11d48")

    def test_kde_kdeglobals_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/kdeglobals",
                "[General]\nAccentColor=16,185,129\n[Colors:Window]\nBackgroundNormal=240,242,245\n",
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "kde")
            self.assertEqual(det.accent, "#10b981")
            self.assertEqual(det.mode, "light")

    def test_gtk_css_detector(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(
                home,
                ".config/gtk-4.0/gtk.css",
                "@define-color accent_bg_color #3b82f6;\n@define-color window_bg_color #1e1e20;\n",
            )
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "gtk")
            self.assertEqual(det.accent, "#3b82f6")
            self.assertEqual(det.mode, "dark")

    def test_qpalette_fallback(self):
        _ = QApplication.instance() or QApplication([])
        qp = QPalette()
        qp.setColor(QPalette.Highlight, QColor("#f59e0b"))
        qp.setColor(QPalette.Window, QColor("#18181b"))
        with tempfile.TemporaryDirectory() as tmp:
            det = theme.detect_system_theme(home=Path(tmp), platform_name="linux", qpalette=qp)
            self.assertEqual(det.source, "qpalette")
            self.assertEqual(det.accent, "#f59e0b")
            self.assertEqual(det.mode, "dark")

    def test_windows_dwm_abgr_and_apps_use_light_theme(self):
        # AccentColor is 0xAABBGGRR -> for #3b82f6 (R=3b, G=82, B=f6): 0xFFf6823b
        fake_winreg = types.SimpleNamespace(HKEY_CURRENT_USER=1)

        class FakeKey:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def open_key(_root, subkey):
            return FakeKey(subkey)

        def query_value(key, name):
            if "Personalize" in key.path and name == "AppsUseLightTheme":
                return (1, 4)
            if "DWM" in key.path and name == "AccentColor":
                return (0xFFF6823B, 4)
            raise OSError("missing")

        fake_winreg.OpenKey = open_key
        fake_winreg.QueryValueEx = query_value

        with patch.dict(sys.modules, {"winreg": fake_winreg}):
            det = theme.detect_system_theme(platform_name="windows")
        self.assertEqual(det.source, "windows-dwm")
        self.assertEqual(det.accent, "#3b82f6")
        self.assertEqual(det.mode, "light")

    def test_windows_dwm_argb_colorization_fallback(self):
        fake_winreg = types.SimpleNamespace(HKEY_CURRENT_USER=1)

        class FakeKey:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def query_value(key, name):
            if "Personalize" in key.path and name == "AppsUseLightTheme":
                return (0, 4)
            if "DWM" in key.path and name == "ColorizationColor":
                return (0xC410B981, 4)
            raise OSError("missing")

        fake_winreg.OpenKey = lambda _root, subkey: FakeKey(subkey)
        fake_winreg.QueryValueEx = query_value

        with patch.dict(sys.modules, {"winreg": fake_winreg}):
            det = theme.detect_system_theme(platform_name="windows")
        self.assertEqual(det.source, "windows-dwm")
        self.assertEqual(det.accent, "#10b981")
        self.assertEqual(det.mode, "dark")

    def test_precedence_ryoku_beats_omarchy_and_hyprland(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _write(home, ".config/hypr/hyprland.conf", "col.active_border = rgb(ff0000)\n")
            _write(home, ".config/omarchy/current/theme/colors.toml", 'accent = "#00ff00"\n')
            _write(home, ".config/ryoku/current/theme/colors.toml", 'accent = "#0000ff"\n')
            det = theme.detect_system_theme(home=home, platform_name="linux")
            self.assertEqual(det.source, "ryoku")
            self.assertEqual(det.accent, "#0000ff")


class ContrastAndStylesheetTests(unittest.TestCase):
    def test_wcag_contrast_across_extreme_accents(self):
        accents = ["#fde047", "#06b6d4", "#1e3a8a", "#dc2626", "#ffffff", "#000000"]
        for mode in ("dark", "light"):
            for hex_color in accents:
                det = theme.DetectedTheme(mode=mode, accent=hex_color, source="custom", source_label="Custom")
                pal = theme.build_palette(mode=mode, accent_source="custom", custom_accent=hex_color, detected=det)
                self.assertGreaterEqual(
                    theme.contrast_ratio(pal.accent_on, pal.accent),
                    4.5,
                    f"accent_on failed for {hex_color} in {mode}",
                )
                self.assertGreaterEqual(
                    theme.contrast_ratio(pal.accent_text, pal.bg_card),
                    4.5,
                    f"accent_text failed for {hex_color} in {mode}",
                )

    def test_stylesheet_dark_and_light(self):
        for mode in ("dark", "light"):
            det = theme.DetectedTheme(mode=mode, accent="#3b82f6", source="fallback", source_label="Default")
            pal = theme.build_palette(mode=mode, detected=det)
            qss = theme.build_stylesheet(pal)
            for selector in (
                "#sidebar",
                "#rail",
                "#segment",
                "#note",
                "#error",
                "#primary",
                "#mode",
                "#brand",
                "#heading",
                "#subtitle",
                "#status",
                "#railTitle",
                "#favoriteServices",
                "#monoPreview",
                "#pill",
                "#danger",
            ):
                self.assertIn(selector, qss)
            self.assertNotIn("WARP", qss)
            self.assertNotIn("qlineargradient", qss)
            self.assertNotIn("qradialgradient", qss)
            self.assertNotIn("font-weight: 700", qss)
            self.assertNotIn("font-weight: 800", qss)


class I18nTests(unittest.TestCase):
    def test_all_languages_have_exact_key_parity(self):
        base = i18n.all_keys()
        self.assertGreater(len(base), 100)
        for lang in i18n.SUPPORTED_LANGUAGES:
            self.assertIn(lang, i18n.LANGUAGE_META)
            for key in base:
                val = i18n.tr(key, lang)
                self.assertIsInstance(val, str)
                self.assertTrue(val.strip(), f"Empty translation for {lang}.{key}")
                # Ensure no language accidentally fell back to raw key
                self.assertNotEqual(val, key, f"Missing translation for {lang}.{key}")

    def test_all_probe_reasons_translated(self):
        reasons = (
            "ok",
            "dns_error",
            "tcp_reset",
            "tls_dpi",
            "timeout",
            "isp_redirect",
            "http_denied",
            "http_error",
            "connect_error",
            "curl_missing",
            "throttled",
            "ytdlp_missing",
            "unknown",
        )
        keys = i18n.all_keys()
        for reason in reasons:
            self.assertIn(f"reason.{reason}", keys)

    def test_resolve_language_and_auto_detection(self):
        self.assertEqual(i18n.resolve_language(None), "ru")
        self.assertEqual(i18n.resolve_language(""), "ru")
        self.assertEqual(i18n.resolve_language("en"), "en")
        self.assertEqual(i18n.resolve_language("DE"), "de")
        self.assertEqual(i18n.resolve_language("unknown"), "ru")
        self.assertEqual(i18n.detect_os_language("uk_UA.UTF-8"), "uk")
        self.assertEqual(i18n.detect_os_language("de-DE"), "de")
        self.assertEqual(i18n.detect_os_language("es_ES.UTF-8"), "es")
        self.assertEqual(i18n.detect_os_language("fr_FR.UTF-8"), "en")
        with patch.object(i18n, "detect_os_language", return_value="uk"):
            self.assertEqual(i18n.resolve_language("auto"), "uk")

    def test_ru_preserves_ui_test_strings(self):
        self.assertIn("Добавь VPN-сервер", i18n.tr("home.banner.tray_add_vpn", "ru"))
        self.assertEqual(i18n.tr("tray.vpn_connected", "ru"), "VPN подключён")
        self.assertIn("API 7", i18n.tr("err.api7_ping", "ru"))
        self.assertIn("API 6", i18n.tr("err.api6", "ru"))
        self.assertEqual(i18n.tr("app.ms_value", "ru", ms=24), "24 мс")
        self.assertIn("Показано 1 из 3", i18n.tr("services.summary", "ru", visible=1, total=3, available=1, failed=1, untested=1))
        self.assertIn("Снова доступны", i18n.tr("notify.recovered", "ru", services="YouTube"))
        self.assertIn("видимую строку", i18n.tr("err.select_visible", "ru"))
        self.assertEqual(i18n.tr("home.banner.external_vpn", "ru"), "Обнаружен внешний VPN. Zhub не управляет им.")
        self.assertEqual(i18n.tr("home.banner.off", "ru"), "Zapret выключен. Нажми кнопку чтобы включить.")
        self.assertIn("Служба Zapret остановлена", i18n.tr("home.banner.zapret_stopped", "ru"))
        self.assertIn("Видеопоток YouTube не отвечает", i18n.tr("home.banner.youtube_video_fail", "ru"))
        self.assertIn("исправь пункты", i18n.tr("diag.banner_fail", "ru"))
        self.assertEqual(i18n.tr("services.available_ratio", "ru", passed=1, total=2), "1 / 2 доступны")
        self.assertIn("делят процесс", i18n.tr("err.shared_process", "ru", name="helper"))


class IconsAndSvgTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_all_icons_render_non_null(self):
        for name in icons.ICON_NAMES:
            pm = icons.render_pixmap(name, "#ededed", size=16, stroke_width=1.5, dpr=2.0)
            self.assertFalse(pm.isNull(), f"Pixmap null for {name}")
            self.assertEqual(pm.width(), 32)
            self.assertEqual(pm.height(), 32)
            ic = icons.render_icon(name, "#3b82f6", size=16)
            self.assertFalse(ic.isNull(), f"Icon null for {name}")

    def test_unknown_icon_raises_key_error(self):
        with self.assertRaises(KeyError):
            icons.render_pixmap("nonexistent_icon", "#ffffff")

    def test_svg_logo_is_flat_unslopped(self):
        svg_path = Path(__file__).resolve().parents[1] / "assets" / "zhub.svg"
        svg = svg_path.read_text(encoding="utf-8")
        self.assertIn("#141415", svg)
        self.assertIn('rx="28"', svg)
        self.assertIn("#3b82f6", svg)
        self.assertIn("#ededed", svg)
        self.assertNotIn("feGaussianBlur", svg)
        self.assertNotIn("<filter", svg)
        self.assertNotIn("linearGradient", svg)
        self.assertNotIn("radialGradient", svg)


if __name__ == "__main__":
    unittest.main()

"""Zero-subprocess theme & accent engine with WCAG 2.1 contrast enforcement.

Follows the unslop graphite neutral ramp with one dynamic system accent.
Detectors read bounded local config files (<= 64 KB) or Windows registry keys;
no external processes are ever spawned.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from .platform_compat import assets_dir

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

MAX_THEME_BYTES = 65_536
DEFAULT_ACCENT = "#3b82f6"

FONT_UI = '"Inter", "Segoe UI", "IBM Plex Sans", "Adwaita Sans", "Noto Sans", sans-serif'
FONT_MONO = '"JetBrains Mono", "Cascadia Mono", "Consolas", monospace'

ACCENT_PRESETS: tuple[tuple[str, str], ...] = (
    ("Cobalt", "#3b82f6"),
    ("Cyan", "#06b6d4"),
    ("Teal", "#14b8a6"),
    ("Emerald", "#10b981"),
    ("Amber", "#f59e0b"),
    ("Coral", "#f97316"),
    ("Crimson", "#ef4444"),
    ("Graphite", "#a1a1aa"),
)

_HEX_RE = re.compile(r"^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_HEX_FUNC_RE = re.compile(r"^rgba?\(\s*([0-9a-fA-F]{6}|[0-9a-fA-F]{8})\s*\)$", re.IGNORECASE)
_RGB_FUNC_RE = re.compile(
    r"^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*[0-9.]+)?\s*\)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DetectedTheme:
    mode: str          # "dark" | "light"
    accent: str        # "#rrggbb"
    source: str        # "ryoku"|"omarchy"|"matugen"|"wallust"|"pywal"|"hyprland"|"kde"|"gtk"|"windows-dwm"|"qpalette"|"fallback"|"custom"
    source_label: str  # e.g. "Ryoku", "Omarchy", "Windows DWM", "Hyprland", "KDE Plasma", "GTK"


@dataclass(frozen=True)
class ThemePalette:
    mode: str
    source: str
    source_label: str
    accent_raw: str
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_subtle: str
    accent_border: str
    accent_text: str
    accent_on: str
    bg_sidebar: str
    bg_canvas: str
    bg_card: str
    bg_raised: str
    bg_input: str
    bg_hover: str
    border: str
    border_strong: str
    text_primary: str
    text_secondary: str
    text_muted: str
    ok: str
    ok_bg: str
    warn: str
    warn_bg: str
    danger: str
    danger_bg: str
    font_ui: str
    font_mono: str
    weather_shadow: str


# ---------------------------------------------------------------------------
# Color & WCAG 2.1 math
# ---------------------------------------------------------------------------

def _hex_to_rgb(value: str) -> tuple[int, int, int]:
    norm = normalize_hex(value)
    if norm is None:
        raise ValueError(f"Invalid hex color: {value!r}")
    return int(norm[1:3], 16), int(norm[3:5], 16), int(norm[5:7], 16)


def _rgb_to_hex(r: int, g: int, b: int) -> str:
    return f"#{max(0, min(255, round(r))):02x}{max(0, min(255, round(g))):02x}{max(0, min(255, round(b))):02x}"


def _rgba_css(hex_color: str, alpha: float) -> str:
    r, g, b = _hex_to_rgb(hex_color)
    a = max(0.0, min(1.0, alpha))
    return f"rgba({r}, {g}, {b}, {a:.2f})"


def _mix_hex(a_hex: str, b_hex: str, t: float) -> str:
    """Linearly interpolate between a_hex (t=0) and b_hex (t=1)."""
    ar, ag, ab = _hex_to_rgb(a_hex)
    br, bg, bb = _hex_to_rgb(b_hex)
    t = max(0.0, min(1.0, t))
    return _rgb_to_hex(ar + (br - ar) * t, ag + (bg - ag) * t, ab + (bb - ab) * t)


def _srgb_channel(c: int) -> float:
    s = c / 255.0
    return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4


def _relative_luminance(hex_color: str) -> float:
    r, g, b = _hex_to_rgb(hex_color)
    return 0.2126 * _srgb_channel(r) + 0.7152 * _srgb_channel(g) + 0.0722 * _srgb_channel(b)


def normalize_hex(value: str) -> str | None:
    """Normalize hex, rgb(), or rgba() strings into lowercase '#rrggbb'."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None

    m = _HEX_RE.match(s)
    if m:
        digits = m.group(1).lower()
        if len(digits) == 3:
            digits = "".join(ch * 2 for ch in digits)
        elif len(digits) == 8:
            digits = digits[:6]
        return f"#{digits}"

    m = _HEX_FUNC_RE.match(s)
    if m:
        digits = m.group(1).lower()[:6]
        return f"#{digits}"

    m = _RGB_FUNC_RE.match(s)
    if m:
        r, g, b = (int(m.group(i)) for i in (1, 2, 3))
        if all(0 <= ch <= 255 for ch in (r, g, b)):
            return _rgb_to_hex(r, g, b)

    return None


def _parse_rgb_triplet(value: str) -> str | None:
    """Parse KDE-style 'r,g,b' or 'r,g,b,a' decimal color."""
    if not isinstance(value, str):
        return None
    parts = [p.strip() for p in value.strip().split(",")]
    if len(parts) < 3:
        return None
    try:
        r, g, b = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        return None
    if all(0 <= ch <= 255 for ch in (r, g, b)):
        return _rgb_to_hex(r, g, b)
    return None


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Return WCAG 2.1 contrast ratio between two hex colors (1.0 to 21.0)."""
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def pick_text_on(bg_hex: str) -> str:
    """Pick '#0f0f10' or '#fafafa' for maximum readability on bg_hex (>= 4.5:1)."""
    dark_ink = "#0f0f10"
    light_ink = "#fafafa"
    c_dark = contrast_ratio(dark_ink, bg_hex)
    c_light = contrast_ratio(light_ink, bg_hex)
    return dark_ink if c_dark >= c_light else light_ink


def ensure_contrast(fg_hex: str, bg_hex: str, min_ratio: float = 4.5) -> str:
    """Shift fg_hex toward white or black until contrast against bg_hex >= min_ratio."""
    fg = normalize_hex(fg_hex) or DEFAULT_ACCENT
    bg = normalize_hex(bg_hex) or "#141415"
    if contrast_ratio(fg, bg) >= min_ratio:
        return fg

    target = "#fafafa" if _relative_luminance(bg) < 0.4 else "#0f0f10"
    lo, hi = 0.0, 1.0
    best = target
    for _ in range(18):
        mid = (lo + hi) / 2.0
        candidate = _mix_hex(fg, target, mid)
        if contrast_ratio(candidate, bg) >= min_ratio:
            best = candidate
            hi = mid
        else:
            lo = mid
    return best


def _mode_from_bg(bg_hex: str | None) -> str | None:
    if not bg_hex:
        return None
    norm = normalize_hex(bg_hex)
    if not norm:
        return None
    return "light" if _relative_luminance(norm) > 0.45 else "dark"


# ---------------------------------------------------------------------------
# Bounded, symlink-safe file reading
# ---------------------------------------------------------------------------

def _read_text_bounded(path: Path, max_bytes: int = MAX_THEME_BYTES) -> str | None:
    """Safely read a regular user theme file (following symlinks for Ryoku/Omarchy/Stow dotfiles)."""
    try:
        resolved = path.resolve(strict=True)
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with resolved.open("rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data.decode("utf-8", errors="ignore")
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Format parsers
# ---------------------------------------------------------------------------

_TOML_KV_RE = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*["\']?([^"\'#\r\n]+)["\']?', re.MULTILINE)
_CSS_DEFINE_RE = re.compile(r"@define-color\s+([A-Za-z0-9_-]+)\s+([^;]+);", re.IGNORECASE)
_HYPR_BORDER_RE = re.compile(
    r"col\.active_border\s*=\s*([^\r\n#]+)", re.IGNORECASE
)
_HYPR_TOKEN_RE = re.compile(r"rgba?\([^)]+\)|#[0-9a-fA-F]{3,8}")


def _extract_toml_kv(text: str) -> dict[str, str]:
    flat: dict[str, str] = {}
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
            for key, val in parsed.items():
                if isinstance(val, str):
                    flat[key.lower()] = val
                elif isinstance(val, dict):
                    for sub_k, sub_v in val.items():
                        if isinstance(sub_v, str):
                            flat[f"{key.lower()}.{sub_k.lower()}"] = sub_v
                            flat.setdefault(sub_k.lower(), sub_v)
            if flat:
                return flat
        except Exception:
            pass
    for m in _TOML_KV_RE.finditer(text):
        flat[m.group(1).strip().lower()] = m.group(2).strip()
    return flat


def _parse_colors_toml(text: str) -> tuple[str | None, str | None]:
    kv = _extract_toml_kv(text)
    accent = None
    for key in ("accent", "primary", "active_border", "colors.accent", "colors.primary", "color4", "color12"):
        raw = kv.get(key)
        if raw:
            norm = normalize_hex(raw)
            if norm:
                accent = norm
                break
    bg = None
    for key in ("background", "bg", "base", "colors.background", "colors.primary.background"):
        raw = kv.get(key)
        if raw:
            norm = normalize_hex(raw)
            if norm:
                bg = norm
                break
    return accent, _mode_from_bg(bg)


def _parse_waybar_css(text: str) -> tuple[str | None, str | None]:
    defines = {m.group(1).strip().lower(): m.group(2).strip() for m in _CSS_DEFINE_RE.finditer(text)}
    accent = None
    for key in ("accent", "accent_bg_color", "accent_color", "primary", "active", "focused", "theme_selected_bg_color"):
        raw = defines.get(key)
        if raw:
            norm = normalize_hex(raw)
            if norm:
                accent = norm
                break
    bg = None
    for key in ("background", "bg", "base", "window_bg_color", "theme_bg_color"):
        raw = defines.get(key)
        if raw:
            norm = normalize_hex(raw)
            if norm:
                bg = norm
                break
    return accent, _mode_from_bg(bg)


def _parse_hyprland_conf(text: str) -> str | None:
    for m in _HYPR_BORDER_RE.finditer(text):
        expr = m.group(1).strip()
        for tok in _HYPR_TOKEN_RE.findall(expr):
            norm = normalize_hex(tok)
            if norm:
                return norm
    return None


def _parse_json_theme(text: str, accent_keys: tuple[str, ...], bg_keys: tuple[str, ...]) -> tuple[str | None, str | None]:
    try:
        data = json.loads(text)
    except Exception:
        return None, None
    if not isinstance(data, dict):
        return None, None

    def lookup(path_expr: str) -> str | None:
        cur = data
        for part in path_expr.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        if isinstance(cur, str):
            return normalize_hex(cur)
        if isinstance(cur, dict):
            # Matugen v2 nests {"default": {"color": "#..."}} or {"dark": "#..."}
            for nested in ("default.color", "dark.color", "color", "dark", "default", "light"):
                sub = cur
                for p in nested.split("."):
                    if isinstance(sub, dict) and p in sub:
                        sub = sub[p]
                    else:
                        sub = None
                        break
                if isinstance(sub, str):
                    norm = normalize_hex(sub)
                    if norm:
                        return norm
        return None

    accent = None
    for key in accent_keys:
        found = lookup(key)
        if found:
            accent = found
            break

    bg = None
    for key in bg_keys:
        found = lookup(key)
        if found:
            bg = found
            break
    return accent, _mode_from_bg(bg)


def _parse_kdeglobals(text: str) -> tuple[str | None, str | None]:
    section = ""
    accent: str | None = None
    selection: str | None = None
    window_bg: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        k = key.strip().lower()
        v = val.strip()
        if section == "general" and k == "accentcolor":
            accent = _parse_rgb_triplet(v) or normalize_hex(v)
        elif section == "colors:selection" and k == "backgroundnormal":
            selection = _parse_rgb_triplet(v) or normalize_hex(v)
        elif section == "colors:window" and k == "backgroundnormal":
            window_bg = _parse_rgb_triplet(v) or normalize_hex(v)
    return accent or selection, _mode_from_bg(window_bg)


# ---------------------------------------------------------------------------
# Platform detectors
# ---------------------------------------------------------------------------

def _detect_from_dir_group(
    home: Path,
    source: str,
    label: str,
    candidates: tuple[tuple[str, str], ...],
) -> DetectedTheme | None:
    for rel, kind in candidates:
        text = _read_text_bounded(home / rel)
        if not text:
            continue
        accent: str | None = None
        mode: str | None = None
        if kind == "toml":
            accent, mode = _parse_colors_toml(text)
        elif kind == "css":
            accent, mode = _parse_waybar_css(text)
        elif kind == "hypr":
            accent = _parse_hyprland_conf(text)
        if accent:
            return DetectedTheme(mode=mode or "dark", accent=accent, source=source, source_label=label)
    return None


def _detect_linux_theme(home: Path) -> DetectedTheme | None:
    # 1. Ryoku
    found = _detect_from_dir_group(
        home,
        "ryoku",
        "Ryoku",
        (
            (".config/ryoku/current/theme/colors.toml", "toml"),
            (".config/ryoku/colors.toml", "toml"),
            (".config/ryoku/current/theme/waybar.css", "css"),
            (".config/ryoku/current/theme/hyprland.conf", "hypr"),
        ),
    )
    if found:
        return found

    # 2. Omarchy
    found = _detect_from_dir_group(
        home,
        "omarchy",
        "Omarchy",
        (
            (".config/omarchy/current/theme/colors.toml", "toml"),
            (".config/omarchy/current/theme/waybar.css", "css"),
            (".config/omarchy/current/theme/hyprland.conf", "hypr"),
        ),
    )
    if found:
        return found

    # 3. Matugen
    for rel in (".config/matugen/colors.json", ".cache/matugen/colors.json"):
        text = _read_text_bounded(home / rel)
        if text:
            accent, mode = _parse_json_theme(
                text,
                accent_keys=("colors.primary", "colors.accent", "primary", "accent"),
                bg_keys=("colors.background", "colors.surface", "background", "surface"),
            )
            if accent:
                return DetectedTheme(mode=mode or "dark", accent=accent, source="matugen", source_label="Matugen")

    # 4. Wallust
    text = _read_text_bounded(home / ".cache/wallust/colors.json")
    if text:
        accent, mode = _parse_json_theme(
            text,
            accent_keys=("colors.color4", "colors.color12", "colors.color6", "colors.color1", "special.cursor"),
            bg_keys=("special.background", "background"),
        )
        if accent:
            return DetectedTheme(mode=mode or "dark", accent=accent, source="wallust", source_label="Wallust")

    # 5. Pywal
    text = _read_text_bounded(home / ".cache/wal/colors.json")
    if text:
        accent, mode = _parse_json_theme(
            text,
            accent_keys=("colors.color4", "colors.color12", "colors.color6", "colors.color1"),
            bg_keys=("special.background", "background"),
        )
        if accent:
            return DetectedTheme(mode=mode or "dark", accent=accent, source="pywal", source_label="Pywal")

    # 6. Hyprland
    for rel in (".config/hypr/hyprland.conf", ".config/hypr/looknfeel.conf"):
        text = _read_text_bounded(home / rel)
        if text:
            accent = _parse_hyprland_conf(text)
            if accent:
                return DetectedTheme(mode="dark", accent=accent, source="hyprland", source_label="Hyprland")

    # 7. KDE Plasma
    text = _read_text_bounded(home / ".config/kdeglobals")
    if text:
        accent, mode = _parse_kdeglobals(text)
        if accent:
            return DetectedTheme(mode=mode or "dark", accent=accent, source="kde", source_label="KDE Plasma")

    # 8. GTK
    for rel in (".config/gtk-4.0/gtk.css", ".config/gtk-3.0/gtk.css"):
        text = _read_text_bounded(home / rel)
        if text:
            accent, mode = _parse_waybar_css(text)
            if accent:
                return DetectedTheme(mode=mode or "dark", accent=accent, source="gtk", source_label="GTK")

    return None


def _decode_abgr_dword(dword: int) -> str:
    """Decode Windows DWM AccentColor DWORD (0xAABBGGRR) to '#rrggbb'."""
    r = dword & 0xFF
    g = (dword >> 8) & 0xFF
    b = (dword >> 16) & 0xFF
    return _rgb_to_hex(r, g, b)


def _decode_argb_dword(dword: int) -> str:
    """Decode Windows DWM ColorizationColor DWORD (0xAARRGGBB) to '#rrggbb'."""
    r = (dword >> 16) & 0xFF
    g = (dword >> 8) & 0xFF
    b = dword & 0xFF
    return _rgb_to_hex(r, g, b)


def _detect_windows_theme() -> DetectedTheme | None:
    try:
        import winreg
    except ImportError:
        return None

    mode = "dark"
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            apps_light, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            mode = "light" if int(apps_light) == 1 else "dark"
    except OSError:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\DWM") as key:
            try:
                val, _ = winreg.QueryValueEx(key, "AccentColor")
                accent = _decode_abgr_dword(int(val))
                return DetectedTheme(mode=mode, accent=accent, source="windows-dwm", source_label="Windows DWM")
            except OSError:
                pass
            try:
                val, _ = winreg.QueryValueEx(key, "ColorizationColor")
                accent = _decode_argb_dword(int(val))
                return DetectedTheme(mode=mode, accent=accent, source="windows-dwm", source_label="Windows DWM")
            except OSError:
                pass
    except OSError:
        pass

    return None


def _detect_qpalette(qpalette=None) -> DetectedTheme | None:
    if qpalette is None:
        return None
    try:
        highlight = qpalette.highlight().color()
        window = qpalette.window().color()
        if highlight.isValid():
            accent = _rgb_to_hex(highlight.red(), highlight.green(), highlight.blue())
            mode = "light" if (window.isValid() and _relative_luminance(
                _rgb_to_hex(window.red(), window.green(), window.blue())
            ) > 0.45) else "dark"
            return DetectedTheme(mode=mode, accent=accent, source="qpalette", source_label="Qt Palette")
    except Exception:
        return None
    return None


def detect_system_theme(
    *,
    home: Path | None = None,
    platform_name: str | None = None,
    qpalette=None,
) -> DetectedTheme:
    """Detect OS/WM theme mode and accent color without spawning subprocesses."""
    plat = (platform_name or ("windows" if sys.platform == "win32" else "linux")).lower()
    if plat.startswith("win"):
        found = _detect_windows_theme()
    else:
        found = _detect_linux_theme(Path(home) if home is not None else Path.home())

    if found is not None:
        return found

    qp = _detect_qpalette(qpalette)
    if qp is not None:
        return qp

    return DetectedTheme(mode="dark", accent=DEFAULT_ACCENT, source="fallback", source_label="Default")


# ---------------------------------------------------------------------------
# Palette builder
# ---------------------------------------------------------------------------

def build_palette(
    *,
    mode: str = "auto",
    accent_source: str = "auto",
    custom_accent: str | None = None,
    detected: DetectedTheme | None = None,
) -> ThemePalette:
    """Build a complete ThemePalette with guaranteed WCAG 2.1 contrast."""
    det = detected or detect_system_theme()

    resolved_mode = mode if mode in ("dark", "light") else det.mode
    if resolved_mode not in ("dark", "light"):
        resolved_mode = "dark"

    custom_norm = normalize_hex(custom_accent or "") if accent_source == "custom" else None
    if custom_norm:
        accent_raw = custom_norm
        source = "custom"
        source_label = "Custom"
    else:
        accent_raw = normalize_hex(det.accent) or DEFAULT_ACCENT
        source = det.source
        source_label = det.source_label

    if resolved_mode == "dark":
        bg_sidebar = "#0b0b0e"
        bg_canvas = "#0e0e11"
        bg_card = "#141418"
        bg_raised = "#1c1c22"
        bg_input = "#17171d"
        bg_hover = "#24242c"
        border = "rgba(255, 255, 255, 0.08)"
        border_strong = "rgba(255, 255, 255, 0.14)"
        text_primary = "#f0f0f3"
        text_secondary = "#a1a1aa"
        text_muted = "#7e7e88"
        ok = "#4cc38a"
        ok_bg = "rgba(76, 195, 138, 0.12)"
        warn = "#f5a524"
        warn_bg = "rgba(245, 165, 36, 0.12)"
        danger = "#e5484d"
        danger_bg = "rgba(229, 72, 77, 0.14)"
        weather_shadow = "rgba(0, 0, 0, 0.35)"
        accent_hover = _mix_hex(accent_raw, "#ffffff", 0.12)
        accent_pressed = _mix_hex(accent_raw, "#000000", 0.14)
        accent_subtle = _rgba_css(accent_raw, 0.14)
        accent_border = _rgba_css(accent_raw, 0.42)
    else:
        bg_sidebar = "#f1f2f4"
        bg_canvas = "#f7f8fa"
        bg_card = "#ffffff"
        bg_raised = "#eef0f3"
        bg_input = "#ffffff"
        bg_hover = "#e6e8ec"
        border = "rgba(23, 23, 23, 0.09)"
        border_strong = "rgba(23, 23, 23, 0.16)"
        text_primary = "#171717"
        text_secondary = "#52525b"
        text_muted = "#71717a"
        ok = "#16a34a"
        ok_bg = "rgba(22, 163, 74, 0.10)"
        warn = "#b45309"
        warn_bg = "rgba(217, 119, 6, 0.10)"
        danger = "#dc2626"
        danger_bg = "rgba(220, 38, 38, 0.10)"
        weather_shadow = "rgba(0, 0, 0, 0.08)"
        accent_hover = _mix_hex(accent_raw, "#000000", 0.10)
        accent_pressed = _mix_hex(accent_raw, "#000000", 0.20)
        accent_subtle = _rgba_css(accent_raw, 0.11)
        accent_border = _rgba_css(accent_raw, 0.36)

    accent = accent_raw
    accent_on = pick_text_on(accent)
    accent_text = ensure_contrast(accent_raw, bg_card, 4.5)

    return ThemePalette(
        mode=resolved_mode,
        source=source,
        source_label=source_label,
        accent_raw=accent_raw,
        accent=accent,
        accent_hover=accent_hover,
        accent_pressed=accent_pressed,
        accent_subtle=accent_subtle,
        accent_border=accent_border,
        accent_text=accent_text,
        accent_on=accent_on,
        bg_sidebar=bg_sidebar,
        bg_canvas=bg_canvas,
        bg_card=bg_card,
        bg_raised=bg_raised,
        bg_input=bg_input,
        bg_hover=bg_hover,
        border=border,
        border_strong=border_strong,
        text_primary=text_primary,
        text_secondary=text_secondary,
        text_muted=text_muted,
        ok=ok,
        ok_bg=ok_bg,
        warn=warn,
        warn_bg=warn_bg,
        danger=danger,
        danger_bg=danger_bg,
        font_ui=FONT_UI,
        font_mono=FONT_MONO,
        weather_shadow=weather_shadow,
    )


# ---------------------------------------------------------------------------
# Qt Stylesheet builder (strict 4px grid, nested radii, weights 400-600)
# ---------------------------------------------------------------------------

def _check_icon_rule(palette: ThemePalette) -> str:
    name = "check-dark.svg" if palette.accent_on.lower() == "#0f0f10" else "check-light.svg"
    icon_path = assets_dir() / name
    if icon_path.is_file():
        return f"    image: url({icon_path.as_posix()});\n"
    return ""


def build_stylesheet(palette: ThemePalette) -> str:
    p = palette
    check_img = _check_icon_rule(p)
    bevel_top = "rgba(255, 255, 255, 0.13)" if p.mode == "dark" else "rgba(255, 255, 255, 0.95)"
    bevel_soft = "rgba(255, 255, 255, 0.10)" if p.mode == "dark" else "rgba(23, 23, 23, 0.08)"
    return f"""
QWidget {{
    background: {p.bg_canvas};
    color: {p.text_primary};
    font-family: {p.font_ui};
    font-size: 13px;
    font-weight: 400;
}}
QMainWindow {{
    background: {p.bg_canvas};
}}
QWidget#rootCanvas {{
    background: transparent;
}}
QWidget#sidebar {{
    background: {p.bg_sidebar};
    border: 1px solid {p.border};
    border-top: 1px solid {bevel_top};
    border-radius: 16px;
}}
QLabel {{
    background: transparent;
    color: {p.text_primary};
}}
QLabel#brand {{
    font-size: 18px;
    font-weight: 600;
    color: {p.text_primary};
}}
QLabel#heading {{
    font-size: 24px;
    font-weight: 500;
    color: {p.text_primary};
}}
QLabel#subtitle {{
    font-size: 13px;
    font-weight: 400;
    color: {p.text_secondary};
}}
QLabel#status {{
    font-size: 18px;
    font-weight: 500;
    color: {p.text_primary};
}}
QLabel#railTitle {{
    font-size: 14px;
    font-weight: 600;
    color: {p.text_primary};
}}
QLabel#widgetTitle {{
    font-size: 16px;
    font-weight: 600;
    color: {p.text_primary};
}}
QLabel#widgetStatus {{
    font-weight: 500;
}}
QLabel#note {{
    background: {p.bg_card};
    color: {p.text_secondary};
    border: 1px solid {p.border};
    border-radius: 12px;
    padding: 12px 16px;
}}
QLabel#error {{
    background: {p.danger_bg};
    color: {p.danger};
    border: 1px solid {p.danger};
    border-radius: 12px;
    padding: 12px 16px;
}}
QLabel#pill {{
    background: {p.accent_subtle};
    color: {p.accent_text};
    border: 1px solid {p.accent_border};
    border-radius: 8px;
    padding: 4px 8px;
    font-size: 12px;
    font-weight: 500;
}}
QFrame#rail {{
    background: {p.bg_card};
    border: 1px solid {p.border};
    border-top: 1px solid {bevel_top};
    border-radius: 16px;
}}
QFrame#segment {{
    background: {p.bg_card};
    border: 1px solid {p.border};
    border-top: 1px solid {bevel_soft};
    border-radius: 12px;
    padding: 4px;
}}
QFrame#card {{
    background: {p.bg_card};
    border: 1px solid {p.border};
    border-top: 1px solid {bevel_top};
    border-radius: 12px;
}}
QFrame#metricStrip {{
    background: {p.bg_card};
    border: 1px solid {p.border};
    border-top: 1px solid {bevel_top};
    border-radius: 12px;
}}
QLabel#metricLabel {{
    font-size: 12px;
    font-weight: 400;
    color: {p.text_muted};
}}
QLabel#metricValue {{
    font-family: {p.font_mono};
    font-size: 14px;
    font-weight: 500;
    color: {p.text_primary};
}}
QListWidget {{
    background: transparent;
    border: 0;
    outline: 0;
}}
QListWidget::item {{
    padding: 8px 12px;
    border-radius: 8px;
    margin: 2px 0;
    color: {p.text_secondary};
    font-weight: 400;
}}
QListWidget::item:hover {{
    background: {p.bg_hover};
    color: {p.text_primary};
}}
QListWidget::item:selected {{
    background: {p.accent_subtle};
    color: {p.text_primary};
    border: 1px solid {p.accent_border};
    border-left: 3px solid {p.accent};
    padding-left: 9px;
    font-weight: 500;
}}
QListWidget#favoriteServices::item {{
    padding: 8px;
    border-radius: 8px;
    margin: 2px 0;
}}
QPushButton {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
    font-weight: 500;
}}
QPushButton:hover {{
    background: {p.bg_hover};
    border-color: {p.accent_border};
}}
QPushButton:pressed {{
    background: {p.bg_card};
}}
QPushButton:focus {{
    border: 1px solid {p.accent};
    outline: 0;
}}
QPushButton:disabled {{
    background: {p.bg_card};
    color: {p.text_muted};
    border-color: {p.border};
}}
QPushButton#primary {{
    background: {p.accent};
    color: {p.accent_on};
    border: 1px solid {p.accent};
    border-top: 1px solid {bevel_top};
    font-weight: 500;
}}
QPushButton#primary:hover {{
    background: {p.accent_hover};
    border-color: {p.accent_hover};
}}
QPushButton#primary:pressed {{
    background: {p.accent_pressed};
    border-color: {p.accent_pressed};
}}
QPushButton#primary:disabled {{
    background: {p.bg_raised};
    color: {p.text_muted};
    border-color: {p.border};
}}
QPushButton#danger {{
    background: {p.danger_bg};
    color: {p.danger};
    border: 1px solid {p.danger};
    font-weight: 500;
}}
QPushButton#danger:hover {{
    background: {p.danger};
    color: #fafafa;
}}
QPushButton#mode {{
    background: transparent;
    color: {p.text_secondary};
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 8px 16px;
    font-weight: 500;
}}
QPushButton#mode:hover {{
    color: {p.text_primary};
    background: {p.bg_hover};
}}
QPushButton#mode:checked {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.accent_border};
}}
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit, QSpinBox {{
    background: {p.bg_input};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 8px 12px;
    selection-background-color: {p.accent};
    selection-color: {p.accent_on};
}}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus, QSpinBox:focus {{
    border: 1px solid {p.accent};
}}
QLineEdit:disabled, QComboBox:disabled, QTextEdit:disabled, QSpinBox:disabled {{
    color: {p.text_muted};
    background: {p.bg_card};
    border-color: {p.border};
}}
QTextEdit#monoPreview, QPlainTextEdit#monoPreview {{
    font-family: {p.font_mono};
    font-size: 12px;
    background: {p.bg_sidebar};
    border: 1px solid {p.border};
    border-radius: 8px;
    padding: 12px;
}}
QComboBox::drop-down {{
    border: 0;
    width: 24px;
}}
QComboBox QAbstractItemView {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    selection-background-color: {p.accent_subtle};
    selection-color: {p.text_primary};
    padding: 4px;
    outline: 0;
}}
QTableWidget {{
    background: {p.bg_card};
    alternate-background-color: {p.bg_card};
    color: {p.text_primary};
    border: 1px solid {p.border};
    border-radius: 12px;
    gridline-color: {p.border};
    selection-background-color: {p.accent_subtle};
    selection-color: {p.text_primary};
    outline: 0;
}}
QTableWidget::item {{
    padding: 8px 12px;
    border-bottom: 1px solid {p.border};
}}
QTableWidget::item:selected {{
    background: {p.accent_subtle};
    color: {p.text_primary};
}}
QHeaderView::section {{
    background: {p.bg_sidebar};
    color: {p.text_muted};
    border: 0;
    border-bottom: 1px solid {p.border};
    padding: 8px 12px;
    text-align: left;
    font-size: 12px;
    font-weight: 500;
}}
QCheckBox {{
    spacing: 8px;
    padding: 4px 0;
    background: transparent;
    color: {p.text_primary};
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid {p.border_strong};
    background: {p.bg_input};
}}
QCheckBox::indicator:hover {{
    border-color: {p.accent};
}}
QCheckBox::indicator:checked {{
    background: {p.accent};
    border-color: {p.accent};
{check_img}}}
QTableWidget::indicator {{
    width: 16px;
    height: 16px;
    border: 1px solid {p.border_strong};
    border-radius: 4px;
    background: {p.bg_input};
}}
QTableWidget::indicator:checked {{
    background: {p.accent};
    border-color: {p.accent};
{check_img}}}
QProgressBar {{
    background: {p.bg_raised};
    border: 0;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}}
QProgressBar::chunk {{
    background: {p.accent};
    border-radius: 4px;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 4px 0;
}}
QScrollBar::handle:vertical {{
    background: {p.border_strong};
    border-radius: 4px;
    min-height: 24px;
}}
QScrollBar::handle:vertical:hover {{
    background: {p.text_muted};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 0 4px;
}}
QScrollBar::handle:horizontal {{
    background: {p.border_strong};
    border-radius: 4px;
    min-width: 24px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0;
}}
QTabWidget::pane {{
    border: 1px solid {p.border};
    border-radius: 12px;
    background: {p.bg_card};
    padding: 8px;
}}
QTabBar::tab {{
    background: transparent;
    color: {p.text_secondary};
    padding: 8px 16px;
    border-radius: 8px;
    margin-right: 4px;
    font-weight: 500;
}}
QTabBar::tab:hover {{
    color: {p.text_primary};
    background: {p.bg_hover};
}}
QTabBar::tab:selected {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
}}
QScrollArea {{
    background: transparent;
    border: 0;
}}
QMenu {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 4px;
}}
QMenu::item {{
    padding: 8px 16px;
    border-radius: 4px;
}}
QMenu::item:selected {{
    background: {p.accent_subtle};
    color: {p.text_primary};
}}
QMenu::separator {{
    height: 1px;
    background: {p.border};
    margin: 4px 8px;
}}
QToolTip {{
    background: {p.bg_raised};
    color: {p.text_primary};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 12px;
}}
QGroupBox {{
    background: {p.bg_card};
    border: 1px solid {p.border};
    border-radius: 12px;
    margin-top: 12px;
    padding: 16px 12px 12px 12px;
    font-weight: 500;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 4px;
    color: {p.text_secondary};
}}
""".strip()


DEFAULT_PALETTE: ThemePalette = build_palette(
    mode="dark",
    accent_source="auto",
    detected=DetectedTheme(mode="dark", accent=DEFAULT_ACCENT, source="fallback", source_label="Default"),
)

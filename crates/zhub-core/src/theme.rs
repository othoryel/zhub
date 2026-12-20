use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
#[cfg(not(windows))]
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::types::{DetectedTheme, UiPrefs};

const MAX_THEME_BYTES: u64 = 65_536;
#[cfg_attr(windows, allow(dead_code))]
const MAX_HYPR_SOURCES: usize = 16;
#[cfg_attr(windows, allow(dead_code))]
const MAX_VAR_EXPANSIONS: usize = 4;
#[cfg(not(windows))]
const PORTAL_TOTAL_BUDGET: Duration = Duration::from_millis(500);
#[cfg(not(windows))]
const SINGLE_CMD_TIMEOUT: Duration = Duration::from_millis(250);
const DEFAULT_ACCENT_DARK: &str = "#2dd4bf";
const DEFAULT_ACCENT_LIGHT: &str = "#0d9488";
const CANVAS_DARK: &str = "#0a0a0d";
const CANVAS_LIGHT: &str = "#f3f5f8";
const FG_DARK: &str = "#07090c";
const FG_BLACK: &str = "#000000";
const FG_LIGHT: &str = "#ffffff";
const MIN_CONTRAST: f64 = 4.5;

#[cfg_attr(windows, allow(dead_code))]
static CSS_DEFINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)@define-color\s+([A-Za-z0-9_-]+)\s+([^;]+);").expect("valid css define regex")
});
#[cfg_attr(windows, allow(dead_code))]
static HYPR_BORDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s{;])(?:general:)?col\.active_border\s*=\s*([^}\r\n]+)")
        .expect("valid hypr border regex")
});
#[cfg_attr(windows, allow(dead_code))]
static HYPR_VAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(.*)$").expect("valid hypr var regex")
});
#[cfg_attr(windows, allow(dead_code))]
static HYPR_SOURCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^source\s*=\s*(.+)$").expect("valid hypr source regex"));
#[cfg_attr(windows, allow(dead_code))]
static COLOR_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"rgba?\([^)]+\)|#[0-9a-fA-F]{3,8}|0x[0-9a-fA-F]{6,8}")
        .expect("valid color token regex")
});
#[cfg_attr(windows, allow(dead_code))]
static PORTAL_UINT32_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\buint32\s+([0-9]+)\b").expect("valid portal uint32 regex"));
#[cfg_attr(windows, allow(dead_code))]
static PORTAL_DOUBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bdouble\s+(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)")
        .expect("valid portal double regex")
});

// ---------------------------------------------------------------------------
// Color math & WCAG 2.1 contrast solver
// ---------------------------------------------------------------------------

fn rgb_to_hex(r: u8, g: u8, b: u8) -> String {
    format!("#{r:02x}{g:02x}{b:02x}")
}

fn hex_to_rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let norm = normalize_hex(hex)?;
    let bytes = norm.as_bytes();
    let r = u8::from_str_radix(std::str::from_utf8(&bytes[1..3]).ok()?, 16).ok()?;
    let g = u8::from_str_radix(std::str::from_utf8(&bytes[3..5]).ok()?, 16).ok()?;
    let b = u8::from_str_radix(std::str::from_utf8(&bytes[5..7]).ok()?, 16).ok()?;
    Some((r, g, b))
}

fn mix_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> (u8, u8, u8) {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| -> u8 {
        (f64::from(x) + (f64::from(y) - f64::from(x)) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    (lerp(a.0, b.0), lerp(a.1, b.1), lerp(a.2, b.2))
}

fn srgb_channel(c: u8) -> f64 {
    let s = f64::from(c) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance_rgb(rgb: (u8, u8, u8)) -> f64 {
    0.2126 * srgb_channel(rgb.0) + 0.7152 * srgb_channel(rgb.1) + 0.0722 * srgb_channel(rgb.2)
}

fn contrast_ratio_rgb(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> f64 {
    let l1 = relative_luminance_rgb(fg);
    let l2 = relative_luminance_rgb(bg);
    let lighter = l1.max(l2);
    let darker = l1.min(l2);
    (lighter + 0.05) / (darker + 0.05)
}

fn ensure_contrast_rgb(fg: (u8, u8, u8), bg: (u8, u8, u8), min_ratio: f64) -> (u8, u8, u8) {
    if contrast_ratio_rgb(fg, bg) >= min_ratio {
        return fg;
    }

    let target = if relative_luminance_rgb(bg) < 0.4 {
        (255u8, 255u8, 255u8)
    } else {
        (0u8, 0u8, 0u8)
    };

    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    let mut best = target;
    for _ in 0..20 {
        let mid = (lo + hi) * 0.5;
        let candidate = mix_rgb(fg, target, mid);
        if contrast_ratio_rgb(candidate, bg) >= min_ratio {
            best = candidate;
            hi = mid;
        } else {
            lo = mid;
        }
    }
    best
}

fn pick_accent_fg(bg: (u8, u8, u8)) -> (&'static str, f64) {
    let dark_rgb = (7u8, 9u8, 12u8); // #07090c
    let black_rgb = (0u8, 0u8, 0u8); // #000000
    let light_rgb = (255u8, 255u8, 255u8); // #ffffff

    let c_dark = contrast_ratio_rgb(dark_rgb, bg);
    let c_light = contrast_ratio_rgb(light_rgb, bg);

    if c_dark >= c_light {
        if c_dark >= MIN_CONTRAST {
            (FG_DARK, c_dark)
        } else {
            let c_black = contrast_ratio_rgb(black_rgb, bg);
            if c_black >= c_light {
                (FG_BLACK, c_black)
            } else {
                (FG_LIGHT, c_light)
            }
        }
    } else {
        (FG_LIGHT, c_light)
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn mode_from_bg(bg_hex: Option<&str>) -> Option<&'static str> {
    let rgb = hex_to_rgb(bg_hex?)?;
    Some(if relative_luminance_rgb(rgb) > 0.45 {
        "light"
    } else {
        "dark"
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_rgb_triplet(raw: &str) -> Option<String> {
    let mut parts = raw.trim().split(',');
    let r: u8 = parts.next()?.trim().parse().ok()?;
    let g: u8 = parts.next()?.trim().parse().ok()?;
    let b: u8 = parts.next()?.trim().parse().ok()?;
    Some(rgb_to_hex(r, g, b))
}

fn parse_css_alpha(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(pct) = s.strip_suffix('%') {
        pct.trim()
            .parse::<f64>()
            .is_ok_and(|a| a.is_finite() && (0.0..=100.0).contains(&a))
    } else {
        s.parse::<f64>()
            .is_ok_and(|a| a.is_finite() && (0.0..=1.0).contains(&a))
    }
}

fn parse_hex_digits(digits: &str) -> Option<String> {
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = digits.to_ascii_lowercase();
    match lower.len() {
        3 => {
            let mut out = String::with_capacity(7);
            out.push('#');
            for ch in lower.chars() {
                out.push(ch);
                out.push(ch);
            }
            Some(out)
        }
        6 => Some(format!("#{lower}")),
        8 => Some(format!("#{}", &lower[..6])),
        _ => None,
    }
}

pub fn normalize_hex(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // 0xrrggbb (or 0xrrggbbaa)
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if rest.len() == 6 || rest.len() == 8 {
            return parse_hex_digits(rest);
        }
        return None;
    }

    // #rgb, #rrggbb, #rrggbbaa (or bare hex)
    if let Some(rest) = s.strip_prefix('#') {
        return parse_hex_digits(rest);
    }
    if (s.len() == 3 || s.len() == 6 || s.len() == 8) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_hex_digits(s);
    }

    // rgb(...) / rgba(...)
    let lower = s.to_ascii_lowercase();
    let inner = if let Some(rest) = lower.strip_prefix("rgba(") {
        rest.strip_suffix(')')
    } else if let Some(rest) = lower.strip_prefix("rgb(") {
        rest.strip_suffix(')')
    } else {
        None
    }?;
    let inner = inner.trim();

    // CSS legacy comma form: rgb(r, g, b) / rgba(r, g, b, a)
    if inner.contains(',') {
        if inner.contains('/') {
            return None;
        }
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 && parts.len() != 4 {
            return None;
        }
        let r: u8 = parts[0].parse().ok()?;
        let g: u8 = parts[1].parse().ok()?;
        let b: u8 = parts[2].parse().ok()?;
        if parts.len() == 4 && !parse_css_alpha(parts[3]) {
            return None;
        }
        return Some(rgb_to_hex(r, g, b));
    }

    // CSS Color 4 space-separated form: rgb(r g b) / rgb(r g b / a)
    if inner.contains(char::is_whitespace) || inner.contains('/') {
        let (rgb_part, alpha_part) = if let Some((left, right)) = inner.split_once('/') {
            if right.contains('/') {
                return None;
            }
            (left.trim(), Some(right.trim()))
        } else {
            (inner, None)
        };
        let parts: Vec<&str> = rgb_part.split_whitespace().collect();
        if parts.len() != 3 {
            return None;
        }
        let r: u8 = parts[0].parse().ok()?;
        let g: u8 = parts[1].parse().ok()?;
        let b: u8 = parts[2].parse().ok()?;
        if let Some(a) = alpha_part {
            if !parse_css_alpha(a) {
                return None;
            }
        }
        return Some(rgb_to_hex(r, g, b));
    }

    // Hyprland hex form: rgb(rrggbb) / rgba(rrggbbaa)
    let stripped = inner.strip_prefix('#').unwrap_or(inner);
    if stripped.len() == 6 || stripped.len() == 8 {
        return parse_hex_digits(stripped);
    }
    None
}

pub fn contrast_ratio(fg_hex: &str, bg_hex: &str) -> f64 {
    match (hex_to_rgb(fg_hex), hex_to_rgb(bg_hex)) {
        (Some(fg), Some(bg)) => contrast_ratio_rgb(fg, bg),
        _ => 1.0,
    }
}

pub fn build_accent_palette(
    hex: &str,
    mode: &str,
    source: &str,
    source_label: &str,
) -> DetectedTheme {
    let resolved_mode = if mode.eq_ignore_ascii_case("light") {
        "light"
    } else {
        "dark"
    };
    let is_dark = resolved_mode == "dark";
    let fallback = if is_dark {
        DEFAULT_ACCENT_DARK
    } else {
        DEFAULT_ACCENT_LIGHT
    };
    let canvas_rgb = if is_dark {
        hex_to_rgb(CANVAS_DARK).unwrap_or((10, 10, 13))
    } else {
        hex_to_rgb(CANVAS_LIGHT).unwrap_or((243, 245, 248))
    };

    let raw_rgb = normalize_hex(hex)
        .and_then(|norm| hex_to_rgb(&norm))
        .unwrap_or_else(|| hex_to_rgb(fallback).unwrap_or((45, 212, 191)));

    let accent_rgb = ensure_contrast_rgb(raw_rgb, canvas_rgb, MIN_CONTRAST);
    let accent = rgb_to_hex(accent_rgb.0, accent_rgb.1, accent_rgb.2);

    let hover_rgb = if is_dark {
        let shifted = mix_rgb(accent_rgb, (255, 255, 255), 0.14);
        if shifted == accent_rgb {
            mix_rgb(accent_rgb, (0, 0, 0), 0.10)
        } else {
            shifted
        }
    } else {
        let shifted = mix_rgb(accent_rgb, (0, 0, 0), 0.12);
        if shifted == accent_rgb {
            mix_rgb(accent_rgb, (255, 255, 255), 0.10)
        } else {
            shifted
        }
    };
    let accent_hover = rgb_to_hex(hover_rgb.0, hover_rgb.1, hover_rgb.2);
    let accent_soft = format!("rgba({}, {}, {}, 0.14)", accent_rgb.0, accent_rgb.1, accent_rgb.2);
    let (accent_fg, ratio) = pick_accent_fg(accent_rgb);

    DetectedTheme {
        mode: resolved_mode.to_string(),
        accent,
        accent_hover,
        accent_soft,
        accent_fg: accent_fg.to_string(),
        contrast_ratio: ratio,
        source: source.to_string(),
        source_label: source_label.to_string(),
    }
}

pub fn resolve_theme(prefs: &UiPrefs, detected: &DetectedTheme) -> DetectedTheme {
    let mode = match prefs.theme_mode.trim().to_ascii_lowercase().as_str() {
        "dark" => "dark",
        "light" => "light",
        _ => {
            if detected.mode.eq_ignore_ascii_case("light") {
                "light"
            } else {
                "dark"
            }
        }
    };

    let accent_source = prefs.accent_source.trim().to_ascii_lowercase();
    let (accent, source, source_label) = match accent_source.as_str() {
        "custom" => {
            if let Some(norm) = normalize_hex(&prefs.custom_accent) {
                (norm, "custom", "Custom")
            } else {
                (
                    detected.accent.clone(),
                    detected.source.as_str(),
                    detected.source_label.as_str(),
                )
            }
        }
        "preset" => {
            if let Some(norm) = normalize_hex(&prefs.custom_accent) {
                (norm, "preset", "Preset")
            } else {
                (
                    detected.accent.clone(),
                    detected.source.as_str(),
                    detected.source_label.as_str(),
                )
            }
        }
        _ => (
            detected.accent.clone(),
            detected.source.as_str(),
            detected.source_label.as_str(),
        ),
    };

    build_accent_palette(&accent, mode, source, source_label)
}

// ---------------------------------------------------------------------------
// Bounded, symlink-following file reading
// ---------------------------------------------------------------------------

#[cfg_attr(windows, allow(dead_code))]
fn read_text_bounded(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).ok()?;
    let meta = fs::metadata(&canonical).ok()?;
    if !meta.is_file() || meta.len() > MAX_THEME_BYTES {
        return None;
    }
    let file = File::open(&canonical).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_THEME_BYTES) as usize);
    file.take(MAX_THEME_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_THEME_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

// ---------------------------------------------------------------------------
// Format parsers
// ---------------------------------------------------------------------------

/// Strip an inline `# comment` only when `#` is preceded by whitespace.
#[cfg_attr(windows, allow(dead_code))]
fn strip_inline_comment(s: &str) -> &str {
    let mut prev_ws = false;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && prev_ws {
            return s[..idx].trim_end();
        }
        prev_ws = ch.is_whitespace();
    }
    s.trim_end()
}

#[cfg_attr(windows, allow(dead_code))]
fn extract_toml_kv(text: &str) -> HashMap<String, String> {
    let mut flat = HashMap::new();
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let header = strip_inline_comment(line);
            if let Some(inner) = header.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = inner.trim().to_ascii_lowercase();
                continue;
            }
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim().to_ascii_lowercase();
        let mut v = val.trim();

        // Strip quotes (keeping '#' inside quoted hex colors!) or trailing inline comments.
        if let Some(inner) = v.strip_prefix('"') {
            if let Some(end) = inner.find('"') {
                v = &inner[..end];
            } else {
                v = inner;
            }
        } else if let Some(inner) = v.strip_prefix('\'') {
            if let Some(end) = inner.find('\'') {
                v = &inner[..end];
            } else {
                v = inner;
            }
        } else {
            v = strip_inline_comment(v);
        }

        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        if !section.is_empty() {
            flat.insert(format!("{section}.{k}"), v.to_string());
        }
        flat.entry(k).or_insert_with(|| v.to_string());
    }
    flat
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_colors_toml(text: &str) -> (Option<String>, Option<&'static str>) {
    let kv = extract_toml_kv(text);
    let accent = [
        "accent",
        "primary",
        "active_border",
        "colors.accent",
        "colors.primary",
        "color4",
        "color12",
    ]
    .into_iter()
    .find_map(|key| kv.get(key).and_then(|v| normalize_hex(v)));

    let bg = [
        "background",
        "bg",
        "base",
        "colors.background",
        "colors.primary.background",
    ]
    .into_iter()
    .find_map(|key| kv.get(key).and_then(|v| normalize_hex(v)));

    (accent, mode_from_bg(bg.as_deref()))
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_kitty_conf(text: &str) -> (Option<String>, Option<&'static str>) {
    let mut kv = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        kv.insert(k.to_ascii_lowercase(), v.to_string());
    }
    let accent = ["active_border_color", "active_tab_background", "color4", "color12", "color6"]
        .into_iter()
        .find_map(|key| kv.get(key).and_then(|v| normalize_hex(v)));
    let bg = kv.get("background").and_then(|v| normalize_hex(v));
    (accent, mode_from_bg(bg.as_deref()))
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_css_defines(text: &str) -> (Option<String>, Option<&'static str>) {
    let mut defines = HashMap::new();
    for cap in CSS_DEFINE_RE.captures_iter(text) {
        if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
            defines.insert(
                k.as_str().trim().to_ascii_lowercase(),
                v.as_str().trim().to_string(),
            );
        }
    }
    let accent = [
        "accent",
        "accent_bg_color",
        "accent_color",
        "primary",
        "active",
        "focused",
        "theme_selected_bg_color",
    ]
    .into_iter()
    .find_map(|key| defines.get(key).and_then(|v| normalize_hex(v)));

    let bg = [
        "background",
        "bg",
        "base",
        "window_bg_color",
        "theme_bg_color",
    ]
    .into_iter()
    .find_map(|key| defines.get(key).and_then(|v| normalize_hex(v)));

    (accent, mode_from_bg(bg.as_deref()))
}

#[cfg_attr(windows, allow(dead_code))]
fn expand_hypr_vars(input: &str, vars: &HashMap<String, String>) -> String {
    if vars.is_empty() || !input.contains('$') {
        return input.to_string();
    }
    let mut keys: Vec<&String> = vars.keys().collect();
    keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut current = input.to_string();
    for _ in 0..MAX_VAR_EXPANSIONS {
        if !current.contains('$') {
            break;
        }
        let mut next = current.clone();
        for key in &keys {
            let needle = format!("${key}");
            if next.contains(&needle) {
                if let Some(val) = vars.get(*key) {
                    next = next.replace(&needle, val);
                }
            }
        }
        if next == current || next.len() > 4096 {
            break;
        }
        current = next;
    }
    current
}

#[cfg_attr(windows, allow(dead_code))]
fn resolve_hypr_source_path(
    raw_expr: &str,
    file_dir: Option<&Path>,
    config_dir: &Path,
) -> Option<PathBuf> {
    let cleaned = raw_expr
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if cleaned.is_empty()
        || cleaned.contains('\0')
        || cleaned.contains('*')
        || cleaned.contains('?')
    {
        return None;
    }
    // Reject any `..` path traversal segment unconditionally.
    if cleaned
        .split(['/', '\\'])
        .any(|seg| seg == "..")
    {
        return None;
    }

    let candidate = if let Some(rest) = cleaned
        .strip_prefix("~/.config/")
        .or_else(|| cleaned.strip_prefix("$HOME/.config/"))
        .or_else(|| cleaned.strip_prefix("$XDG_CONFIG_HOME/"))
    {
        config_dir.join(rest)
    } else if cleaned.starts_with("~/") || cleaned.starts_with("$HOME/") {
        return None;
    } else {
        let p = Path::new(cleaned);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            file_dir.unwrap_or(config_dir).join(p)
        }
    };

    let canon_cfg = fs::canonicalize(config_dir).ok()?;
    let canon_target = fs::canonicalize(&candidate).ok()?;
    if !canon_target.starts_with(&canon_cfg) {
        return None;
    }
    Some(canon_target)
}

#[cfg_attr(windows, allow(dead_code))]
fn collect_hyprland_lines(
    text: &str,
    file_dir: Option<&Path>,
    config_dir: Option<&Path>,
    depth: u8,
    sources_read: &mut usize,
    vars: &mut HashMap<String, String>,
    border_exprs: &mut Vec<String>,
) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(cap) = HYPR_VAR_RE.captures(line) {
            if let (Some(name), Some(val)) = (cap.get(1), cap.get(2)) {
                let value = strip_inline_comment(val.as_str()).trim().to_string();
                vars.insert(name.as_str().to_string(), value);
            }
            continue;
        }
        if let Some(cap) = HYPR_SOURCE_RE.captures(line) {
            if depth == 0 && *sources_read < MAX_HYPR_SOURCES {
                if let (Some(cfg_dir), Some(rhs)) = (config_dir, cap.get(1)) {
                    let raw_path = strip_inline_comment(rhs.as_str());
                    let expanded = expand_hypr_vars(raw_path, vars);
                    if let Some(src_path) = resolve_hypr_source_path(&expanded, file_dir, cfg_dir) {
                        *sources_read += 1;
                        if let Some(src_text) = read_text_bounded(&src_path) {
                            collect_hyprland_lines(
                                &src_text,
                                src_path.parent(),
                                Some(cfg_dir),
                                1,
                                sources_read,
                                vars,
                                border_exprs,
                            );
                        }
                    }
                }
            }
            continue;
        }
        if let Some(cap) = HYPR_BORDER_RE.captures(line) {
            if let Some(expr) = cap.get(1) {
                border_exprs.push(strip_inline_comment(expr.as_str()).trim().to_string());
            }
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_hyprland_conf(
    text: &str,
    file_dir: Option<&Path>,
    config_dir: Option<&Path>,
) -> Option<String> {
    let mut vars = HashMap::new();
    let mut border_exprs = Vec::new();
    let mut sources_read = 0;
    collect_hyprland_lines(
        text,
        file_dir,
        config_dir,
        0,
        &mut sources_read,
        &mut vars,
        &mut border_exprs,
    );
    // Later assignments override earlier ones (e.g., main config overrides sourced theme).
    for expr in border_exprs.into_iter().rev() {
        let expanded = expand_hypr_vars(&expr, &vars);
        for m in COLOR_TOKEN_RE.find_iter(&expanded) {
            if let Some(norm) = normalize_hex(m.as_str()) {
                return Some(norm);
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn lookup_json_color(root: &Value, path_expr: &str) -> Option<String> {
    let mut cur = root;
    for part in path_expr.split('.') {
        cur = cur.get(part)?;
    }
    if let Some(s) = cur.as_str() {
        return normalize_hex(s);
    }
    if cur.is_object() {
        for nested in ["default.color", "dark.color", "color", "dark", "default", "light"] {
            let mut sub = cur;
            let mut ok = true;
            for p in nested.split('.') {
                match sub.get(p) {
                    Some(next) => sub = next,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if let Some(s) = sub.as_str() {
                    if let Some(norm) = normalize_hex(s) {
                        return Some(norm);
                    }
                }
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_json_theme(
    text: &str,
    accent_keys: &[&str],
    bg_keys: &[&str],
) -> (Option<String>, Option<&'static str>) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return (None, None);
    };
    if !val.is_object() {
        return (None, None);
    }
    let accent = accent_keys
        .iter()
        .find_map(|key| lookup_json_color(&val, key));
    let bg = bg_keys.iter().find_map(|key| lookup_json_color(&val, key));
    (accent, mode_from_bg(bg.as_deref()))
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_pywal_colors_txt(text: &str) -> (Option<String>, Option<&'static str>) {
    let lines: Vec<String> = text
        .lines()
        .filter_map(|line| normalize_hex(line))
        .collect();
    let accent = [4usize, 12, 6, 1]
        .into_iter()
        .find_map(|idx| lines.get(idx).cloned());
    let bg = lines.first().map(String::as_str);
    (accent, mode_from_bg(bg))
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_kdeglobals(text: &str) -> (Option<String>, Option<&'static str>) {
    let mut section = String::new();
    let mut accent: Option<String> = None;
    let mut selection: Option<String> = None;
    let mut window_bg: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim().to_ascii_lowercase();
        let v = val.trim();
        if section == "general" && k == "accentcolor" {
            accent = parse_rgb_triplet(v).or_else(|| normalize_hex(v));
        } else if section == "colors:selection" && k == "backgroundnormal" {
            selection = parse_rgb_triplet(v).or_else(|| normalize_hex(v));
        } else if section == "colors:window" && k == "backgroundnormal" {
            window_bg = parse_rgb_triplet(v).or_else(|| normalize_hex(v));
        }
    }
    (accent.or(selection), mode_from_bg(window_bg.as_deref()))
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_gtk_settings_ini_dark(text: &str) -> Option<&'static str> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with('[') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("gtk-application-prefer-dark-theme") {
            let v = val.trim().to_ascii_lowercase();
            return match v.as_str() {
                "1" | "true" | "yes" => Some("dark"),
                "0" | "false" | "no" => Some("light"),
                _ => None,
            };
        }
    }
    None
}

/// Map GNOME 47+ `org.gnome.desktop.interface accent-color` names to libadwaita hex values.
#[cfg_attr(windows, allow(dead_code))]
fn parse_gnome_accent_name(raw: &str) -> Option<&'static str> {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim()
        .to_ascii_lowercase();
    match cleaned.as_str() {
        "blue" => Some("#3584e4"),
        "teal" => Some("#2190a4"),
        "green" => Some("#3a944a"),
        "yellow" => Some("#c88800"),
        "orange" => Some("#ed5b00"),
        "red" => Some("#e62d42"),
        "pink" => Some("#d56199"),
        "purple" => Some("#9141ac"),
        "slate" => Some("#6f8396"),
        _ => None,
    }
}

/// Parse XDG Desktop Portal `org.freedesktop.appearance color-scheme` (or gsettings string).
#[cfg_attr(windows, allow(dead_code))]
fn parse_portal_color_scheme(raw: &str) -> Option<&'static str> {
    if let Some(cap) = PORTAL_UINT32_RE.captures(raw) {
        return match cap.get(1)?.as_str() {
            "1" => Some("dark"),
            "2" => Some("light"),
            _ => None,
        };
    }
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim()
        .to_ascii_lowercase();
    match cleaned.as_str() {
        "1" | "prefer-dark" => Some("dark"),
        "2" | "prefer-light" => Some("light"),
        _ => None,
    }
}

/// Parse XDG Desktop Portal `org.freedesktop.appearance accent-color` `(ddd)` RGB floats in `0.0..=1.0`.
#[cfg_attr(windows, allow(dead_code))]
fn parse_portal_rgb_floats(raw: &str) -> Option<String> {
    let mut vals: Vec<f64> = Vec::with_capacity(3);
    if raw.to_ascii_lowercase().contains("double") {
        for cap in PORTAL_DOUBLE_RE.captures_iter(raw) {
            vals.push(cap.get(1)?.as_str().parse::<f64>().ok()?);
        }
    } else {
        let trimmed = raw
            .trim()
            .trim_matches(|c: char| matches!(c, '(' | ')' | '<' | '>' | ',' | ' ' | '\t' | '\r' | '\n'));
        if trimmed.is_empty() {
            return None;
        }
        let iter: Vec<&str> = if trimmed.contains(',') {
            trimmed.split(',').map(str::trim).collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        for part in iter {
            vals.push(part.parse::<f64>().ok()?);
        }
    }
    if vals.len() != 3 {
        return None;
    }
    if vals.iter().any(|v| !v.is_finite() || !(0.0..=1.0).contains(v)) {
        return None;
    }
    let to_u8 = |v: f64| (v * 255.0).round().clamp(0.0, 255.0) as u8;
    Some(rgb_to_hex(to_u8(vals[0]), to_u8(vals[1]), to_u8(vals[2])))
}

// ---------------------------------------------------------------------------
// Platform detectors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
enum DesktopKind {
    Kde,
    Gnome,
    Hyprland,
    Sway,
    Xfce,
    Other,
}

#[cfg_attr(windows, allow(dead_code))]
fn classify_desktop(xdg_current_desktop: Option<&str>) -> DesktopKind {
    let Some(raw) = xdg_current_desktop else {
        return DesktopKind::Other;
    };
    for token in raw.split(':').map(|s| s.trim().to_ascii_lowercase()) {
        if token.is_empty() {
            continue;
        }
        if token == "kde" || token.contains("plasma") {
            return DesktopKind::Kde;
        }
        if token.contains("gnome")
            || token == "ubuntu"
            || token == "pop"
            || token == "zorin"
        {
            return DesktopKind::Gnome;
        }
        if token.contains("hyprland") {
            return DesktopKind::Hyprland;
        }
        if token.contains("sway") {
            return DesktopKind::Sway;
        }
        if token.contains("xfce") {
            return DesktopKind::Xfce;
        }
    }
    DesktopKind::Other
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
struct SystemHint {
    accent: Option<String>,
    accent_source: Option<&'static str>,
    accent_label: Option<&'static str>,
    mode: Option<&'static str>,
    mode_source: Option<&'static str>,
    mode_label: Option<&'static str>,
}

#[cfg_attr(windows, allow(dead_code))]
fn resolve_xdg_path(
    env_val: Option<&str>,
    dirs_fallback: Option<PathBuf>,
    home: Option<&Path>,
    default_rel: &str,
) -> Option<PathBuf> {
    if let Some(val) = env_val {
        let p = PathBuf::from(val);
        if !p.as_os_str().is_empty() && p.is_absolute() {
            return Some(p);
        }
    }
    if let Some(p) = dirs_fallback {
        if !p.as_os_str().is_empty() && p.is_absolute() {
            return Some(p);
        }
    }
    home.map(|h| h.join(default_rel))
}

#[cfg(not(windows))]
fn resolve_xdg_dir(
    env_var: &str,
    dirs_fallback: fn() -> Option<PathBuf>,
    home: Option<&Path>,
    default_rel: &str,
) -> Option<PathBuf> {
    let env_val = std::env::var(env_var).ok();
    resolve_xdg_path(env_val.as_deref(), dirs_fallback(), home, default_rel)
}

#[cfg(not(windows))]
fn run_command_bounded(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    use std::process::{Command, Stdio};
    use std::thread;

    if timeout.is_zero() {
        return None;
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    if !status.success() {
        return None;
    }
    let stdout = child.stdout.take()?;
    let mut buf = Vec::with_capacity(256);
    stdout.take(4096).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(not(windows))]
fn remaining_cmd_timeout(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem < Duration::from_millis(20) {
        None
    } else {
        Some(rem.min(SINGLE_CMD_TIMEOUT))
    }
}

#[cfg(not(windows))]
fn query_portal_setting(key: &str, deadline: Instant) -> Option<String> {
    let timeout = remaining_cmd_timeout(deadline)?;
    let reply_timeout = format!("--reply-timeout={}", timeout.as_millis().clamp(20, 250));
    let setting_arg = format!("string:{key}");
    run_command_bounded(
        "dbus-send",
        &[
            "--session",
            "--print-reply=literal",
            &reply_timeout,
            "--dest=org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Settings.Read",
            "string:org.freedesktop.appearance",
            &setting_arg,
        ],
        timeout,
    )
}

#[cfg(not(windows))]
fn detect_portal_and_gnome_hint(desktop: DesktopKind) -> Option<SystemHint> {
    let deadline = Instant::now() + PORTAL_TOTAL_BUDGET;
    let mut hint = SystemHint::default();

    if desktop == DesktopKind::Gnome {
        if let Some(timeout) = remaining_cmd_timeout(deadline) {
            if let Some(out) = run_command_bounded(
                "gsettings",
                &["get", "org.gnome.desktop.interface", "color-scheme"],
                timeout,
            ) {
                if let Some(mode) = parse_portal_color_scheme(&out) {
                    hint.mode = Some(mode);
                    hint.mode_source = Some("gnome");
                    hint.mode_label = Some("GNOME");
                }
            }
        }
        if let Some(timeout) = remaining_cmd_timeout(deadline) {
            if let Some(out) = run_command_bounded(
                "gsettings",
                &["get", "org.gnome.desktop.interface", "accent-color"],
                timeout,
            ) {
                if let Some(hex) = parse_gnome_accent_name(&out) {
                    hint.accent = Some(hex.to_string());
                    hint.accent_source = Some("gnome");
                    hint.accent_label = Some("GNOME");
                }
            }
        }
    }

    if hint.mode.is_none() {
        if let Some(out) = query_portal_setting("color-scheme", deadline) {
            if let Some(mode) = parse_portal_color_scheme(&out) {
                hint.mode = Some(mode);
                hint.mode_source = Some("portal");
                hint.mode_label = Some("Desktop Portal");
            }
        }
    }
    if hint.accent.is_none() {
        if let Some(out) = query_portal_setting("accent-color", deadline) {
            if let Some(hex) = parse_portal_rgb_floats(&out) {
                hint.accent = Some(hex);
                hint.accent_source = Some("portal");
                hint.accent_label = Some("Desktop Portal");
            }
        }
    }

    // On non-GNOME desktops, only read `color-scheme` from gsettings (defaults to
    // `'default'` -> None); never read `accent-color` because GNOME schemas default to `'blue'`.
    if desktop != DesktopKind::Gnome && hint.mode.is_none() {
        if let Some(timeout) = remaining_cmd_timeout(deadline) {
            if let Some(out) = run_command_bounded(
                "gsettings",
                &["get", "org.gnome.desktop.interface", "color-scheme"],
                timeout,
            ) {
                if let Some(mode) = parse_portal_color_scheme(&out) {
                    hint.mode = Some(mode);
                    hint.mode_source = Some("gnome");
                    hint.mode_label = Some("GNOME");
                }
            }
        }
    }

    if hint.accent.is_some() || hint.mode.is_some() {
        Some(hint)
    } else {
        None
    }
}

#[derive(Copy, Clone)]
#[cfg_attr(windows, allow(dead_code))]
enum FileKind {
    Toml,
    Css,
    Hypr,
    Kitty,
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_from_dir_group(
    config_dir: &Path,
    preferred_mode: Option<&'static str>,
    source: &str,
    label: &str,
    candidates: &[(&str, FileKind)],
) -> Option<DetectedTheme> {
    for (rel, kind) in candidates {
        let path = config_dir.join(rel);
        let Some(text) = read_text_bounded(&path) else {
            continue;
        };
        let (accent, mode) = match kind {
            FileKind::Toml => parse_colors_toml(&text),
            FileKind::Css => parse_css_defines(&text),
            FileKind::Hypr => (
                parse_hyprland_conf(&text, path.parent(), Some(config_dir)),
                None,
            ),
            FileKind::Kitty => parse_kitty_conf(&text),
        };
        if let Some(hex) = accent {
            return Some(build_accent_palette(
                &hex,
                mode.or(preferred_mode).unwrap_or("dark"),
                source,
                label,
            ));
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_ryoku(
    config_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    if let Some(cfg) = config_dir {
        if let Some(found) = detect_from_dir_group(
            cfg,
            preferred_mode,
            "ryoku",
            "Ryoku",
            &[
                ("ryoku/current/theme/colors.toml", FileKind::Toml),
                ("ryoku/colors.toml", FileKind::Toml),
                ("ryoku/current/theme/waybar.css", FileKind::Css),
                ("ryoku/current/theme/hyprland.conf", FileKind::Hypr),
            ],
        ) {
            return Some(found);
        }
    }
    if let Some(cache) = cache_dir {
        if let Some(text) = read_text_bounded(&cache.join("ryoku/colors.json")) {
            let (accent, mode) = parse_json_theme(
                &text,
                &["colors.primary", "colors.accent", "primary", "accent", "colors.color4"],
                &["colors.background", "special.background", "background"],
            );
            if let Some(hex) = accent {
                return Some(build_accent_palette(
                    &hex,
                    mode.or(preferred_mode).unwrap_or("dark"),
                    "ryoku",
                    "Ryoku",
                ));
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_omarchy(
    config_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    detect_from_dir_group(
        config_dir?,
        preferred_mode,
        "omarchy",
        "Omarchy",
        &[
            ("omarchy/current/theme/colors.toml", FileKind::Toml),
            ("omarchy/current/theme/waybar.css", FileKind::Css),
            ("omarchy/current/theme/hyprland.conf", FileKind::Hypr),
            ("omarchy/current/theme/alacritty.toml", FileKind::Toml),
            ("omarchy/current/theme/kitty.conf", FileKind::Kitty),
        ],
    )
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_matugen(
    config_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let json_candidates = [
        config_dir.map(|d| d.join("matugen/colors.json")),
        cache_dir.map(|d| d.join("matugen/colors.json")),
    ];
    for path in json_candidates.into_iter().flatten() {
        if let Some(text) = read_text_bounded(&path) {
            let (accent, mode) = parse_json_theme(
                &text,
                &["colors.primary", "colors.accent", "primary", "accent"],
                &["colors.background", "colors.surface", "background", "surface"],
            );
            if let Some(hex) = accent {
                return Some(build_accent_palette(
                    &hex,
                    mode.or(preferred_mode).unwrap_or("dark"),
                    "matugen",
                    "Matugen",
                ));
            }
        }
    }
    if let Some(cfg) = config_dir {
        for rel in ["gtk-3.0/colors.css", "waybar/colors.css"] {
            if let Some(text) = read_text_bounded(&cfg.join(rel)) {
                let (accent, mode) = parse_css_defines(&text);
                if let Some(hex) = accent {
                    return Some(build_accent_palette(
                        &hex,
                        mode.or(preferred_mode).unwrap_or("dark"),
                        "matugen",
                        "Matugen",
                    ));
                }
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_wallust(
    config_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let json_candidates = [
        cache_dir.map(|d| d.join("wallust/colors.json")),
        config_dir.map(|d| d.join("wallust/colors.json")),
    ];
    for path in json_candidates.into_iter().flatten() {
        if let Some(text) = read_text_bounded(&path) {
            let (accent, mode) = parse_json_theme(
                &text,
                &[
                    "colors.color4",
                    "colors.color12",
                    "colors.color6",
                    "colors.color1",
                    "special.cursor",
                ],
                &["special.background", "background"],
            );
            if let Some(hex) = accent {
                return Some(build_accent_palette(
                    &hex,
                    mode.or(preferred_mode).unwrap_or("dark"),
                    "wallust",
                    "Wallust",
                ));
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_pywal(
    cache_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let cache = cache_dir?;
    if let Some(text) = read_text_bounded(&cache.join("wal/colors.json")) {
        let (accent, mode) = parse_json_theme(
            &text,
            &["colors.color4", "colors.color12", "colors.color6", "colors.color1"],
            &["special.background", "background"],
        );
        if let Some(hex) = accent {
            return Some(build_accent_palette(
                &hex,
                mode.or(preferred_mode).unwrap_or("dark"),
                "pywal",
                "Pywal",
            ));
        }
    }
    if let Some(text) = read_text_bounded(&cache.join("wal/colors")) {
        let (accent, mode) = parse_pywal_colors_txt(&text);
        if let Some(hex) = accent {
            return Some(build_accent_palette(
                &hex,
                mode.or(preferred_mode).unwrap_or("dark"),
                "pywal",
                "Pywal",
            ));
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_hyprland(
    config_dir: Option<&Path>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let cfg = config_dir?;
    for rel in ["hypr/hyprland.conf", "hypr/looknfeel.conf"] {
        let path = cfg.join(rel);
        if let Some(text) = read_text_bounded(&path) {
            if let Some(hex) = parse_hyprland_conf(&text, path.parent(), Some(cfg)) {
                return Some(build_accent_palette(
                    &hex,
                    preferred_mode.unwrap_or("dark"),
                    "hyprland",
                    "Hyprland",
                ));
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_kde(
    kde_parsed: &(Option<String>, Option<&'static str>),
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    kde_parsed.0.as_deref().map(|hex| {
        build_accent_palette(
            hex,
            kde_parsed.1.or(preferred_mode).unwrap_or("dark"),
            "kde",
            "KDE Plasma",
        )
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_portal_or_gnome(
    hint: Option<&SystemHint>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let h = hint?;
    let hex = h.accent.as_deref()?;
    Some(build_accent_palette(
        hex,
        h.mode.or(preferred_mode).unwrap_or("dark"),
        h.accent_source.unwrap_or("portal"),
        h.accent_label.unwrap_or("Desktop Portal"),
    ))
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_gtk(
    config_dir: Option<&Path>,
    gtk_ini_mode: Option<&'static str>,
    preferred_mode: Option<&'static str>,
) -> Option<DetectedTheme> {
    let cfg = config_dir?;
    for rel in ["gtk-4.0/gtk.css", "gtk-3.0/gtk.css"] {
        if let Some(text) = read_text_bounded(&cfg.join(rel)) {
            let (accent, mode) = parse_css_defines(&text);
            if let Some(hex) = accent {
                return Some(build_accent_palette(
                    &hex,
                    mode.or(gtk_ini_mode).or(preferred_mode).unwrap_or("dark"),
                    "gtk",
                    "GTK",
                ));
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn detect_linux_theme_with_dirs(
    config_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    xdg_current_desktop: Option<&str>,
    hint: Option<&SystemHint>,
) -> Option<DetectedTheme> {
    let desktop = classify_desktop(xdg_current_desktop);

    let kde_parsed = config_dir
        .and_then(|cfg| read_text_bounded(&cfg.join("kdeglobals")))
        .map(|text| parse_kdeglobals(&text))
        .unwrap_or((None, None));

    let gtk_ini_mode = config_dir.and_then(|cfg| {
        ["gtk-4.0/settings.ini", "gtk-3.0/settings.ini"]
            .into_iter()
            .find_map(|rel| {
                read_text_bounded(&cfg.join(rel)).and_then(|t| parse_gtk_settings_ini_dark(&t))
            })
    });

    let kde_mode_entry = kde_parsed.1.map(|m| (m, "kde", "KDE Plasma"));
    let gtk_mode_entry = gtk_ini_mode.map(|m| (m, "gtk", "GTK"));
    let hint_mode_entry = hint.and_then(|h| {
        h.mode.map(|m| {
            (
                m,
                h.mode_source.unwrap_or("portal"),
                h.mode_label.unwrap_or("Desktop Portal"),
            )
        })
    });

    let chosen_mode = match desktop {
        DesktopKind::Kde => kde_mode_entry.or(hint_mode_entry).or(gtk_mode_entry),
        DesktopKind::Gnome => hint_mode_entry.or(gtk_mode_entry).or(kde_mode_entry),
        _ => hint_mode_entry.or(gtk_mode_entry).or(kde_mode_entry),
    };
    let preferred_mode = chosen_mode.map(|(m, _, _)| m);

    // 1–4. Active dynamic ricing tools (always highest priority).
    if let Some(found) = detect_ryoku(config_dir, cache_dir, preferred_mode)
        .or_else(|| detect_omarchy(config_dir, preferred_mode))
        .or_else(|| detect_matugen(config_dir, cache_dir, preferred_mode))
        .or_else(|| detect_wallust(config_dir, cache_dir, preferred_mode))
    {
        return Some(found);
    }

    // 5–9. Desktop-aware ordering: on KDE/GNOME/Hyprland/Sway/XFCE, prioritize active
    // desktop theme sources ahead of potentially stale `~/.cache/wal/colors.json`.
    let found = match desktop {
        DesktopKind::Kde => detect_kde(&kde_parsed, preferred_mode)
            .or_else(|| detect_portal_or_gnome(hint, preferred_mode))
            .or_else(|| detect_gtk(config_dir, gtk_ini_mode, preferred_mode))
            .or_else(|| detect_hyprland(config_dir, preferred_mode))
            .or_else(|| detect_pywal(cache_dir, preferred_mode)),
        DesktopKind::Gnome => detect_portal_or_gnome(hint, preferred_mode)
            .or_else(|| detect_gtk(config_dir, gtk_ini_mode, preferred_mode))
            .or_else(|| detect_kde(&kde_parsed, preferred_mode))
            .or_else(|| detect_hyprland(config_dir, preferred_mode))
            .or_else(|| detect_pywal(cache_dir, preferred_mode)),
        DesktopKind::Hyprland => detect_hyprland(config_dir, preferred_mode)
            .or_else(|| detect_portal_or_gnome(hint, preferred_mode))
            .or_else(|| detect_gtk(config_dir, gtk_ini_mode, preferred_mode))
            .or_else(|| detect_kde(&kde_parsed, preferred_mode))
            .or_else(|| detect_pywal(cache_dir, preferred_mode)),
        DesktopKind::Sway | DesktopKind::Xfce => detect_portal_or_gnome(hint, preferred_mode)
            .or_else(|| detect_gtk(config_dir, gtk_ini_mode, preferred_mode))
            .or_else(|| detect_kde(&kde_parsed, preferred_mode))
            .or_else(|| detect_hyprland(config_dir, preferred_mode))
            .or_else(|| detect_pywal(cache_dir, preferred_mode)),
        DesktopKind::Other => detect_pywal(cache_dir, preferred_mode)
            .or_else(|| detect_hyprland(config_dir, preferred_mode))
            .or_else(|| detect_kde(&kde_parsed, preferred_mode))
            .or_else(|| detect_portal_or_gnome(hint, preferred_mode))
            .or_else(|| detect_gtk(config_dir, gtk_ini_mode, preferred_mode)),
    };

    if found.is_some() {
        return found;
    }

    // 10. Preserve detected light/dark mode even when no custom accent is set.
    if let Some((mode, src, label)) = chosen_mode {
        let default_hex = if mode == "light" {
            DEFAULT_ACCENT_LIGHT
        } else {
            DEFAULT_ACCENT_DARK
        };
        return Some(build_accent_palette(default_hex, mode, src, label));
    }

    None
}

#[cfg(any(windows, test))]
fn decode_abgr_dword(dword: u32) -> String {
    let r = (dword & 0xFF) as u8;
    let g = ((dword >> 8) & 0xFF) as u8;
    let b = ((dword >> 16) & 0xFF) as u8;
    rgb_to_hex(r, g, b)
}

#[cfg(any(windows, test))]
fn decode_argb_dword(dword: u32) -> String {
    let r = ((dword >> 16) & 0xFF) as u8;
    let g = ((dword >> 8) & 0xFF) as u8;
    let b = (dword & 0xFF) as u8;
    rgb_to_hex(r, g, b)
}

#[cfg(windows)]
fn detect_windows_theme() -> Option<DetectedTheme> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut mode = "dark";
    if let Ok(key) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
    {
        if let Ok(apps_light) = key.get_value::<u32, _>("AppsUseLightTheme") {
            mode = if apps_light == 1 { "light" } else { "dark" };
        }
    }

    if let Ok(dwm) = hkcu.open_subkey(r"Software\Microsoft\Windows\DWM") {
        if let Ok(accent_color) = dwm.get_value::<u32, _>("AccentColor") {
            let hex = decode_abgr_dword(accent_color);
            return Some(build_accent_palette(
                &hex,
                mode,
                "windows-dwm",
                "Windows DWM",
            ));
        }
        if let Ok(colorization) = dwm.get_value::<u32, _>("ColorizationColor") {
            let hex = decode_argb_dword(colorization);
            return Some(build_accent_palette(
                &hex,
                mode,
                "windows-dwm",
                "Windows DWM",
            ));
        }
    }

    None
}

pub fn detect_system_theme() -> DetectedTheme {
    #[cfg(windows)]
    {
        if let Some(found) = detect_windows_theme() {
            return found;
        }
    }

    #[cfg(not(windows))]
    {
        let home = dirs::home_dir();
        let config_dir =
            resolve_xdg_dir("XDG_CONFIG_HOME", dirs::config_dir, home.as_deref(), ".config");
        let cache_dir =
            resolve_xdg_dir("XDG_CACHE_HOME", dirs::cache_dir, home.as_deref(), ".cache");
        let xdg_desktop = std::env::var("XDG_CURRENT_DESKTOP").ok();
        let desktop = classify_desktop(xdg_desktop.as_deref());
        let hint = detect_portal_and_gnome_hint(desktop);
        if let Some(found) = detect_linux_theme_with_dirs(
            config_dir.as_deref(),
            cache_dir.as_deref(),
            xdg_desktop.as_deref(),
            hint.as_ref(),
        ) {
            return found;
        }
    }

    build_accent_palette(DEFAULT_ACCENT_DARK, "dark", "fallback", "Default Teal")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn normalize_hex_formats() {
        assert_eq!(normalize_hex("#abc"), Some("#aabbcc".to_string()));
        assert_eq!(normalize_hex("#2DD4BF"), Some("#2dd4bf".to_string()));
        assert_eq!(normalize_hex("#2dd4bfff"), Some("#2dd4bf".to_string()));
        assert_eq!(normalize_hex("0x3B82F6"), Some("#3b82f6".to_string()));
        assert_eq!(normalize_hex("rgb(45, 212, 191)"), Some("#2dd4bf".to_string()));
        assert_eq!(
            normalize_hex("rgba(13, 148, 136, 0.75)"),
            Some("#0d9488".to_string())
        );
        assert_eq!(normalize_hex("rgb(33ccffee)"), Some("#33ccff".to_string()));
        assert_eq!(normalize_hex("rgba(00ff99aa)"), Some("#00ff99".to_string()));
        assert_eq!(normalize_hex("2dd4bf"), Some("#2dd4bf".to_string()));

        // CSS Color 4 space-separated rgb()/rgba()
        assert_eq!(normalize_hex("rgb(45 212 191)"), Some("#2dd4bf".to_string()));
        assert_eq!(normalize_hex("rgba(45 212 191)"), Some("#2dd4bf".to_string()));
        assert_eq!(
            normalize_hex("rgb(45 212 191 / 0.5)"),
            Some("#2dd4bf".to_string())
        );
        assert_eq!(
            normalize_hex("rgba(13 148 136 / 75%)"),
            Some("#0d9488".to_string())
        );
        assert_eq!(
            normalize_hex("rgb(10 20 30/0.8)"),
            Some("#0a141e".to_string())
        );

        // Invalid inputs
        assert_eq!(normalize_hex(""), None);
        assert_eq!(normalize_hex("#12"), None);
        assert_eq!(normalize_hex("#12345"), None);
        assert_eq!(normalize_hex("#zzzzzz"), None);
        assert_eq!(normalize_hex("rgb(300, 0, 0)"), None);
        assert_eq!(normalize_hex("rgba(10, 20, 30, 1.5)"), None);
        assert_eq!(normalize_hex("rgb(300 0 0)"), None);
        assert_eq!(normalize_hex("rgb(10 20)"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 40)"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 / 1.5)"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 / -0.1)"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 / 150%)"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 / )"), None);
        assert_eq!(normalize_hex("rgb(10 20 30 / 0.5 / 0.5)"), None);
        assert_eq!(normalize_hex("rgb(10, 20, 30 / 0.5)"), None);
        assert_eq!(normalize_hex("not-a-color"), None);
    }

    #[test]
    fn windows_dwm_dword_decoding() {
        assert_eq!(decode_abgr_dword(0xFF00B4D8), "#d8b400");
        assert_eq!(decode_abgr_dword(0xFFD47800), "#0078d4");
        assert_eq!(decode_argb_dword(0xC40078D4), "#0078d4");
    }

    #[test]
    fn wcag_contrast_guarantee_across_tricky_colors() {
        let colors = [
            "#ffff00", // pure yellow
            "#0a1040", // deep navy
            "#2dd4bf", // bright cyan
            "#ffffff", // pure white
            "#000000", // pure black
            "#ff00ff", // magenta
            "#808080", // mid gray
            "#111111", // near black
            "#767676", // WCAG edge gray
            "#0d9488", // teal
            "#ef4444", // red
            "#22c55e", // green
        ];
        for mode in ["dark", "light"] {
            let canvas = if mode == "dark" {
                CANVAS_DARK
            } else {
                CANVAS_LIGHT
            };
            for hex in colors {
                let p = build_accent_palette(hex, mode, "test", "Test");
                assert!(
                    p.contrast_ratio >= 4.5,
                    "fg/accent contrast too low for {hex} in {mode}: {} (accent={}, fg={})",
                    p.contrast_ratio,
                    p.accent,
                    p.accent_fg
                );
                assert!(
                    contrast_ratio(&p.accent, canvas) >= 4.5,
                    "accent/canvas contrast too low for {hex} in {mode}: {} (accent={}, canvas={canvas})",
                    contrast_ratio(&p.accent, canvas),
                    p.accent
                );
                assert!(p.accent_soft.starts_with("rgba(") && p.accent_soft.ends_with(", 0.14)"));
            }
        }
    }

    #[test]
    fn resolve_xdg_path_respects_env_and_fallbacks() {
        let tmp = tempdir().unwrap();
        let env_abs = tmp.path().join("custom-xdg");
        let dirs_abs = tmp.path().join("dirs-xdg");
        let home = tmp.path().join("fake-home");

        assert_eq!(
            resolve_xdg_path(
                Some(env_abs.to_str().unwrap()),
                Some(dirs_abs.clone()),
                Some(&home),
                ".config"
            ),
            Some(env_abs)
        );
        // Relative XDG env path must be ignored per XDG Base Dir spec.
        assert_eq!(
            resolve_xdg_path(
                Some("relative/config"),
                Some(dirs_abs.clone()),
                Some(&home),
                ".config"
            ),
            Some(dirs_abs)
        );
        assert_eq!(
            resolve_xdg_path(Some(""), None, Some(&home), ".cache"),
            Some(home.join(".cache"))
        );
        assert_eq!(resolve_xdg_path(None, None, None, ".config"), None);
    }

    #[test]
    fn extract_toml_kv_handles_unquoted_hex_and_inline_comments() {
        let raw = r##"
[colors] # section comment
accent = #ff00aa # neon pink
secondary = #22c55e	# tab comment
quoted = "#0ea5e9" # quoted hex
no_ws = foo#bar
background = #f8fafc # light bg
"##;
        let kv = extract_toml_kv(raw);
        assert_eq!(kv.get("colors.accent").map(String::as_str), Some("#ff00aa"));
        assert_eq!(
            kv.get("colors.secondary").map(String::as_str),
            Some("#22c55e")
        );
        assert_eq!(kv.get("colors.quoted").map(String::as_str), Some("#0ea5e9"));
        assert_eq!(kv.get("colors.no_ws").map(String::as_str), Some("foo#bar"));
        assert_eq!(
            kv.get("colors.background").map(String::as_str),
            Some("#f8fafc")
        );

        let (accent, mode) = parse_colors_toml(raw);
        assert_eq!(accent.as_deref(), Some("#ff00aa"));
        assert_eq!(mode, Some("light"));
    }

    #[test]
    fn detect_ryoku_colors_toml() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let dir = xdg_cfg.join("ryoku/current/theme");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("colors.toml"),
            "accent = \"#22c55e\"\nbackground = \"#0f172a\"\n",
        )
        .unwrap();

        let detected = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(detected.source, "ryoku");
        assert_eq!(detected.source_label, "Ryoku");
        assert_eq!(detected.mode, "dark");
        assert_eq!(detected.accent, "#22c55e");
    }

    #[test]
    fn detect_omarchy_waybar_css_and_unquoted_toml() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let dir = xdg_cfg.join("omarchy/current/theme");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("waybar.css"),
            "@define-color accent #f59e0b;\n@define-color background #11111b;\n",
        )
        .unwrap();

        let detected = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(detected.source, "omarchy");
        assert_eq!(detected.source_label, "Omarchy");
        assert_eq!(detected.accent, "#f59e0b");

        fs::write(
            dir.join("colors.toml"),
            "accent = #38bdf8 # omarchy sky\nbackground = #0b1120 # deep dark\n",
        )
        .unwrap();
        let from_toml = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(from_toml.source, "omarchy");
        assert_eq!(from_toml.accent, "#38bdf8");
        assert_eq!(from_toml.mode, "dark");
    }

    #[test]
    fn detect_matugen_json_and_css4() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let matugen_dir = xdg_cfg.join("matugen");
        fs::create_dir_all(&matugen_dir).unwrap();
        fs::write(
            matugen_dir.join("colors.json"),
            r##"{"colors":{"primary":{"dark":{"color":"#a855f7"}},"background":{"dark":{"color":"#11111b"}}}}"##,
        )
        .unwrap();

        let detected = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(detected.source, "matugen");
        assert_eq!(detected.source_label, "Matugen");
        assert_eq!(detected.mode, "dark");
        assert_eq!(detected.accent, "#a855f7");

        fs::remove_file(matugen_dir.join("colors.json")).unwrap();
        let gtk3_dir = xdg_cfg.join("gtk-3.0");
        fs::create_dir_all(&gtk3_dir).unwrap();
        fs::write(
            gtk3_dir.join("colors.css"),
            "@define-color accent_color rgb(56 189 248 / 0.9);\n@define-color window_bg_color rgb(248 250 252);\n",
        )
        .unwrap();

        let from_css = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(from_css.source, "matugen");
        assert_eq!(from_css.mode, "light");
        assert!(from_css.contrast_ratio >= 4.5);
    }

    #[test]
    fn detect_wallust_json() {
        let tmp = tempdir().unwrap();
        let xdg_cache = tmp.path().join("xdg-cache");
        let dir = xdg_cache.join("wallust");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("colors.json"),
            r##"{"special":{"background":"#12121a"},"colors":{"color4":"#14b8a6"}}"##,
        )
        .unwrap();

        let detected = detect_linux_theme_with_dirs(None, Some(&xdg_cache), None, None).unwrap();
        assert_eq!(detected.source, "wallust");
        assert_eq!(detected.source_label, "Wallust");
        assert_eq!(detected.mode, "dark");
        assert_eq!(detected.accent, "#14b8a6");
    }

    #[test]
    fn detect_pywal_json_and_fallback_txt() {
        let tmp = tempdir().unwrap();
        let xdg_cache = tmp.path().join("xdg-cache");
        let dir = xdg_cache.join("wal");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("colors.json"),
            r##"{"special":{"background":"#f5f5f5"},"colors":{"color4":"#2563eb"}}"##,
        )
        .unwrap();

        let detected = detect_linux_theme_with_dirs(None, Some(&xdg_cache), None, None).unwrap();
        assert_eq!(detected.source, "pywal");
        assert_eq!(detected.mode, "light");
        assert!(detected.contrast_ratio >= 4.5);

        fs::remove_file(dir.join("colors.json")).unwrap();
        fs::write(
            dir.join("colors"),
            "#101014\n#111111\n#222222\n#333333\n#38bdf8\n",
        )
        .unwrap();
        let detected_txt =
            detect_linux_theme_with_dirs(None, Some(&xdg_cache), None, None).unwrap();
        assert_eq!(detected_txt.source, "pywal");
        assert_eq!(detected_txt.accent, "#38bdf8");
    }

    #[test]
    fn detect_hyprland_conf_source_vars_and_security() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let dir = xdg_cfg.join("hypr");
        fs::create_dir_all(&dir).unwrap();

        // File outside config_dir must never be loaded via `..` traversal.
        fs::write(tmp.path().join("secret.conf"), "$leak = #ff0000\n").unwrap();
        // Level 2 file must never be followed (strictly 1 level deep).
        fs::write(dir.join("level2.conf"), "$deep = #00ff00\n").unwrap();
        fs::write(
            dir.join("colors.conf"),
            "source = ./level2.conf\n$accent = rgb(51 204 255 / 0.9) # sky border\n",
        )
        .unwrap();
        fs::write(
            dir.join("hyprland.conf"),
            "source = ../secret.conf\n\
             source = ./colors.conf\n\
             # col.active_border = #000000\n\
             general {\n\
                 col.active_border = $accent $deep 45deg # active\n\
             }\n",
        )
        .unwrap();

        // Portal light mode must NOT be overwritten with hardcoded "dark".
        let light_hint = SystemHint {
            mode: Some("light"),
            mode_source: Some("portal"),
            mode_label: Some("Desktop Portal"),
            ..Default::default()
        };
        let detected = detect_linux_theme_with_dirs(
            Some(&xdg_cfg),
            None,
            Some("Hyprland"),
            Some(&light_hint),
        )
        .unwrap();
        assert_eq!(detected.source, "hyprland");
        assert_eq!(detected.mode, "light");
        assert!(detected.contrast_ratio >= 4.5);

        // Verify direct parser rejects `..` and ignores 2nd-level source.
        let main_text = fs::read_to_string(dir.join("hyprland.conf")).unwrap();
        assert_eq!(
            parse_hyprland_conf(&main_text, Some(&dir), Some(&xdg_cfg)),
            Some("#33ccff".to_string())
        );

        let depth2_only = "source = ./colors.conf\ncol.active_border = $deep\n";
        assert_eq!(
            parse_hyprland_conf(depth2_only, Some(&dir), Some(&xdg_cfg)),
            None
        );

        let traversal_only =
            "source = ../../secret.conf\ngeneral {\n col.active_border = $leak\n}\n";
        assert_eq!(
            parse_hyprland_conf(traversal_only, Some(&dir), Some(&xdg_cfg)),
            None
        );

        // Verify `~/.config/` mapping loads sourced file, and later assignment overrides it.
        fs::write(dir.join("override.conf"), "col.active_border = #112233\n").unwrap();
        assert_eq!(
            parse_hyprland_conf(
                "source = ~/.config/hypr/override.conf\n",
                Some(&dir),
                Some(&xdg_cfg)
            ),
            Some("#112233".to_string())
        );
        let override_main =
            "source = ~/.config/hypr/override.conf\ncol.active_border = #ff5500 # override\n";
        assert_eq!(
            parse_hyprland_conf(override_main, Some(&dir), Some(&xdg_cfg)),
            Some("#ff5500".to_string())
        );
    }

    #[test]
    fn detect_kde_plasma_with_and_without_accent() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        fs::create_dir_all(&xdg_cfg).unwrap();
        fs::write(
            xdg_cfg.join("kdeglobals"),
            "[General]\nAccentColor=61,174,233\n[Colors:Window]\nBackgroundNormal=239,240,241\n",
        )
        .unwrap();

        let detected =
            detect_linux_theme_with_dirs(Some(&xdg_cfg), None, Some("KDE"), None).unwrap();
        assert_eq!(detected.source, "kde");
        assert_eq!(detected.source_label, "KDE Plasma");
        assert_eq!(detected.mode, "light");
        assert!(detected.contrast_ratio >= 4.5);

        // Light mode MUST be preserved even without any custom accent color.
        fs::write(
            xdg_cfg.join("kdeglobals"),
            "[Colors:Window]\nBackgroundNormal=239,240,241\n",
        )
        .unwrap();
        let mode_only =
            detect_linux_theme_with_dirs(Some(&xdg_cfg), None, Some("KDE"), None).unwrap();
        assert_eq!(mode_only.source, "kde");
        assert_eq!(mode_only.mode, "light");
        assert!(mode_only.contrast_ratio >= 4.5);
    }

    #[test]
    fn detect_gtk4_with_and_without_css() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let dir = xdg_cfg.join("gtk-4.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("settings.ini"),
            "[Settings]\ngtk-application-prefer-dark-theme=0\n",
        )
        .unwrap();

        // Mode-only fallback when no gtk.css accent exists.
        let mode_only = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(mode_only.source, "gtk");
        assert_eq!(mode_only.mode, "light");
        assert!(mode_only.contrast_ratio >= 4.5);

        fs::write(
            dir.join("gtk.css"),
            "@define-color accent_bg_color #0ea5e9;\n",
        )
        .unwrap();
        let detected = detect_linux_theme_with_dirs(Some(&xdg_cfg), None, None, None).unwrap();
        assert_eq!(detected.source, "gtk");
        assert_eq!(detected.mode, "light");
        assert!(detected.contrast_ratio >= 4.5);
    }

    #[test]
    fn gnome_and_portal_parsers_and_detection() {
        assert_eq!(parse_gnome_accent_name("'blue'"), Some("#3584e4"));
        assert_eq!(parse_gnome_accent_name("teal"), Some("#2190a4"));
        assert_eq!(parse_gnome_accent_name("green"), Some("#3a944a"));
        assert_eq!(parse_gnome_accent_name("yellow"), Some("#c88800"));
        assert_eq!(parse_gnome_accent_name("orange"), Some("#ed5b00"));
        assert_eq!(parse_gnome_accent_name("red"), Some("#e62d42"));
        assert_eq!(parse_gnome_accent_name("pink"), Some("#d56199"));
        assert_eq!(parse_gnome_accent_name("\"PURPLE\""), Some("#9141ac"));
        assert_eq!(parse_gnome_accent_name("slate"), Some("#6f8396"));
        assert_eq!(parse_gnome_accent_name("invalid"), None);

        assert_eq!(
            parse_portal_color_scheme("   variant       variant          uint32 1\n"),
            Some("dark")
        );
        assert_eq!(parse_portal_color_scheme("(<uint32 2>,)"), Some("light"));
        assert_eq!(parse_portal_color_scheme("variant uint32 0"), None);
        assert_eq!(parse_portal_color_scheme("'prefer-dark'\n"), Some("dark"));
        assert_eq!(parse_portal_color_scheme("'prefer-light'\n"), Some("light"));
        assert_eq!(parse_portal_color_scheme("'default'\n"), None);
        assert_eq!(
            parse_portal_color_scheme("method return time=1700000000 serial=2\n"),
            None
        );

        assert_eq!(
            parse_portal_rgb_floats(
                "variant variant struct {\n  double 0.207843\n  double 0.517647\n  double 0.894118\n}"
            ),
            Some("#3584e4".to_string())
        );
        assert_eq!(
            parse_portal_rgb_floats("(<<(0.207843, 0.517647, 0.894118)>>,)"),
            Some("#3584e4".to_string())
        );
        assert_eq!(parse_portal_rgb_floats("double -1.0 double 0.5 double 0.5"), None);
        assert_eq!(parse_portal_rgb_floats("double 1.2 double 0.5 double 0.5"), None);
        assert_eq!(parse_portal_rgb_floats("double 0.2 double 0.5"), None);

        // Mode-only GNOME hint preserves light mode with default teal.
        let mode_only = SystemHint {
            mode: Some("light"),
            mode_source: Some("gnome"),
            mode_label: Some("GNOME"),
            ..Default::default()
        };
        let detected =
            detect_linux_theme_with_dirs(None, None, Some("ubuntu:GNOME"), Some(&mode_only))
                .unwrap();
        assert_eq!(detected.source, "gnome");
        assert_eq!(detected.mode, "light");
        assert!(detected.contrast_ratio >= 4.5);
    }

    #[test]
    fn stale_pywal_deferred_on_active_desktops() {
        let tmp = tempdir().unwrap();
        let xdg_cfg = tmp.path().join("xdg-config");
        let xdg_cache = tmp.path().join("xdg-cache");
        fs::create_dir_all(xdg_cache.join("wal")).unwrap();
        fs::write(
            xdg_cache.join("wal/colors.json"),
            r##"{"special":{"background":"#000000"},"colors":{"color4":"#ff0000"}}"##,
        )
        .unwrap();

        // KDE with no DE accent still falls back to pywal.
        let kde_pywal =
            detect_linux_theme_with_dirs(Some(&xdg_cfg), Some(&xdg_cache), Some("KDE"), None)
                .unwrap();
        assert_eq!(kde_pywal.source, "pywal");

        // KDE beats stale pywal once kdeglobals has an accent (and beats leftover hyprland.conf).
        fs::create_dir_all(xdg_cfg.join("hypr")).unwrap();
        fs::write(
            xdg_cfg.join("hypr/hyprland.conf"),
            "general { col.active_border = #00ff00 }\n",
        )
        .unwrap();
        fs::write(
            xdg_cfg.join("kdeglobals"),
            "[General]\nAccentColor=53,132,228\n[Colors:Window]\nBackgroundNormal=239,240,241\n",
        )
        .unwrap();
        let kde_wins =
            detect_linux_theme_with_dirs(Some(&xdg_cfg), Some(&xdg_cache), Some("KDE"), None)
                .unwrap();
        assert_eq!(kde_wins.source, "kde");
        assert_eq!(kde_wins.mode, "light");

        // Hyprland beats stale pywal.
        let hypr_wins =
            detect_linux_theme_with_dirs(Some(&xdg_cfg), Some(&xdg_cache), Some("Hyprland"), None)
                .unwrap();
        assert_eq!(hypr_wins.source, "hyprland");

        // GNOME Portal beats stale pywal.
        let gnome_hint = SystemHint {
            accent: Some("#9141ac".to_string()),
            accent_source: Some("gnome"),
            accent_label: Some("GNOME"),
            mode: Some("dark"),
            mode_source: Some("gnome"),
            mode_label: Some("GNOME"),
        };
        let gnome_wins = detect_linux_theme_with_dirs(
            Some(&xdg_cfg),
            Some(&xdg_cache),
            Some("ubuntu:GNOME"),
            Some(&gnome_hint),
        )
        .unwrap();
        assert_eq!(gnome_wins.source, "gnome");
        assert!(gnome_wins.contrast_ratio >= 4.5);

        // Sway and XFCE prioritize GTK ahead of stale pywal.
        fs::create_dir_all(xdg_cfg.join("gtk-4.0")).unwrap();
        fs::write(
            xdg_cfg.join("gtk-4.0/gtk.css"),
            "@define-color accent_bg_color #2190a4;\n",
        )
        .unwrap();
        for de in ["sway", "XFCE"] {
            let detected =
                detect_linux_theme_with_dirs(Some(&xdg_cfg), Some(&xdg_cache), Some(de), None)
                    .unwrap();
            assert_eq!(detected.source, "gtk", "expected gtk to beat pywal on {de}");
        }
    }

    #[test]
    fn resolve_theme_honors_mode_and_custom_accent() {
        let detected = build_accent_palette("#3b82f6", "dark", "ryoku", "Ryoku");
        let prefs = UiPrefs {
            theme_mode: "light".to_string(),
            accent_source: "custom".to_string(),
            custom_accent: "#f59e0b".to_string(),
            ..Default::default()
        };
        let resolved = resolve_theme(&prefs, &detected);
        assert_eq!(resolved.mode, "light");
        assert_eq!(resolved.source, "custom");
        assert!(resolved.contrast_ratio >= 4.5);

        let fallback_prefs = UiPrefs {
            theme_mode: "auto".to_string(),
            accent_source: "system".to_string(),
            custom_accent: "#f59e0b".to_string(),
            ..Default::default()
        };
        let sys = resolve_theme(&fallback_prefs, &detected);
        assert_eq!(sys.mode, "dark");
        assert_eq!(sys.source, "ryoku");
        assert_eq!(sys.accent, detected.accent);
    }
}

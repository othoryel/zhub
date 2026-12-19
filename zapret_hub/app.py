"""Native desktop interface for zhub. All privileged networking stays in the service."""
from __future__ import annotations

import base64
import copy
import json
import math
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from PySide6.QtCore import (
    QEasingCurve,
    QIODevice,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSaveFile,
    QSettings,
    QSize,
    Qt,
    QThread,
    QTimer,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QColorDialog,
    QComboBox,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import i18n, icons, ipc, platform_compat, theme, zapret_config
from .app_inventory import installed_apps
from .core import catalog, hostname, strategies
from .netdiag import diagnose_network
from .service import SOCKET
from .weather import WEATHER_MODES, WeatherLayer
from .win_zapret import WinZapretController

STYLE = theme.build_stylesheet(theme.DEFAULT_PALETTE)

_RGBA_RE = re.compile(r'rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)')

INTERVAL_PRESETS: tuple[tuple[int | None, str], ...] = (
    (15, 'interval.15m'),
    (30, 'interval.30m'),
    (60, 'interval.1h'),
    (120, 'interval.2h'),
    (360, 'interval.6h'),
    (720, 'interval.12h'),
    (1440, 'interval.24h'),
    (None, 'interval.custom'),
)

NAV_ITEMS: tuple[tuple[str, str], ...] = (
    ('nav.home', 'home'),
    ('nav.services', 'services'),
    ('nav.strategies', 'strategies'),
    ('nav.vpn', 'vpn'),
    ('nav.apps', 'apps'),
    ('nav.history', 'history'),
    ('nav.config', 'config'),
    ('nav.settings', 'settings'),
)

_DESYNC_PRESETS = (
    'multisplit',
    'fake,multisplit',
    'fake,multidisorder',
    'fake,fakedsplit',
    'fake,fakeddisorder',
    'fake,split2',
    'fake,disorder2',
    'fake',
    'split2',
    'disorder2',
    'hostfakesplit',
    'syndata',
)

_FOOLING_PRESETS = (
    '',
    'badseq',
    'md5sig',
    'ts',
    'badsum',
    'datanoack',
    'badseq,md5sig',
    'ts,md5sig',
    'hopbyhop',
    'hopbyhop2',
)


def _qcolor(value: str, alpha_override: int | None = None) -> QColor:
    """Parse '#rrggbb' or 'rgba(r, g, b, a)' CSS strings into a QColor."""
    m = _RGBA_RE.match((value or '').strip())
    if m:
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        a = int(round(float(m.group(4)) * 255)) if m.group(4) is not None else 255
        if alpha_override is not None:
            a = alpha_override
        return QColor(r, g, b, max(0, min(255, a)))
    c = QColor(value)
    if alpha_override is not None:
        c.setAlpha(max(0, min(255, alpha_override)))
    return c


def rpc(request):
    return ipc.rpc_call(request)


def local_diagnose():
    """Read-only fallback so the setup wizard can run if the Hub service is down."""
    if platform_compat.IS_WINDOWS:
        checks = WinZapretController().diagnostics(api_version=0)
        for item in checks:
            if item.get('id') == 'hub':
                item['ok'] = False
                item['detail'] = 'Служба Zhub не запущена.'
        return {'api_version': 0, 'checks': checks, 'ok': all(item['ok'] for item in checks)}

    def command(args):
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=5)
            return result.returncode, (result.stdout or result.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as error:
            return 1, str(error)

    def file_status(path, nonempty=False):
        try:
            info = path.stat()
            return path.is_file() and (not nonempty or info.st_size > 0)
        except OSError:
            return False

    hub = command(['systemctl', 'is-active', 'zapret-hub.service'])
    active = command(['systemctl', 'is-active', 'zapret.service'])
    enabled = command(['systemctl', 'is-enabled', 'zapret.service'])
    loaded = command(['systemctl', 'show', '--property=LoadState', '--value', 'zapret.service'])
    config = Path('/opt/zapret/config')
    hostlist = Path('/opt/zapret/ipset/zapret-hosts-user.txt')
    checks = [
        {'id': 'hub', 'label': 'Служба Zhub запущена', 'ok': hub[1] == 'active', 'detail': hub[1] or 'Systemd не вернул состояние службы.'},
        {'id': 'zapret_unit', 'label': 'Служба Zapret установлена', 'ok': loaded[0] == 0 and loaded[1] == 'loaded', 'detail': loaded[1] or 'Systemd не нашёл zapret.service.'},
        {'id': 'zapret_enabled', 'label': 'Автозапуск Zapret включён', 'ok': enabled[1] in {'enabled', 'static', 'indirect', 'generated', 'transient'}, 'detail': enabled[1] or 'Systemd не вернул состояние автозапуска.'},
        {'id': 'zapret_active', 'label': 'Zapret сейчас работает', 'ok': active[1] == 'active', 'detail': active[1] or 'Служба Zapret не запущена.'},
        {'id': 'config', 'label': 'Конфигурация найдена', 'ok': file_status(config, True), 'detail': 'Файл конфигурации найден.' if file_status(config, True) else 'Нет /opt/zapret/config или файл пуст.'},
        {'id': 'hostlist', 'label': 'Список сервисов найден', 'ok': file_status(hostlist), 'detail': 'Список доменов найден.' if file_status(hostlist) else 'Нет пользовательского hostlist-файла.'},
    ]
    return {'api_version': 0, 'checks': checks, 'ok': all(item['ok'] for item in checks)}


class Task(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn())
        except Exception as e:
            self.failed.emit(str(e))


class BrandMark(QWidget):
    """Flat instrument-ring logo mark tinted to the active palette."""

    def __init__(self, palette: theme.ThemePalette = theme.DEFAULT_PALETTE, parent=None):
        super().__init__(parent)
        self.palette = palette
        self.setFixedSize(24, 24)

    def set_palette(self, palette: theme.ThemePalette):
        self.palette = palette
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        pal = self.palette
        # Flat tile
        p.setPen(QPen(_qcolor(pal.border_strong), 1.0))
        p.setBrush(_qcolor(pal.bg_card))
        p.drawRoundedRect(QRectF(0.5, 0.5, 23.0, 23.0), 6.0, 6.0)
        # Subtle instrument ring
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(_qcolor(pal.border_strong), 1.3))
        p.drawEllipse(QRectF(4.5, 4.5, 15.0, 15.0))
        # Accent arc
        accent_pen = QPen(_qcolor(pal.accent), 1.6)
        accent_pen.setCapStyle(Qt.RoundCap)
        p.setPen(accent_pen)
        p.drawArc(QRectF(4.5, 4.5, 15.0, 15.0), 30 * 16, 65 * 16)
        # Crisp Z glyph
        z_pen = QPen(_qcolor(pal.text_primary), 1.7)
        z_pen.setCapStyle(Qt.RoundCap)
        z_pen.setJoinStyle(Qt.RoundJoin)
        p.setPen(z_pen)
        path = QPainterPath()
        path.moveTo(9.0, 9.0)
        path.lineTo(15.0, 9.0)
        path.lineTo(9.0, 15.0)
        path.lineTo(15.0, 15.0)
        p.drawPath(path)
        p.end()


class StatusDot(QWidget):
    """Quiet live connection status dot (signature detail)."""

    def __init__(self, color: str = '#85858b', parent=None):
        super().__init__(parent)
        self._color = color
        self.setFixedSize(10, 10)

    def set_color(self, color: str):
        if color != self._color:
            self._color = color
            self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        p.setPen(Qt.NoPen)
        p.setBrush(_qcolor(self._color))
        p.drawEllipse(QRectF(1.0, 1.0, 8.0, 8.0))
        p.end()


class RootCanvas(QWidget):
    """Subtle atmospheric canvas with an ultra-quiet accent horizon bloom."""

    def __init__(self, palette: theme.ThemePalette = theme.DEFAULT_PALETTE, parent=None):
        super().__init__(parent)
        self.setObjectName('rootCanvas')
        self.palette = palette

    def set_palette(self, palette: theme.ThemePalette):
        self.palette = palette
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        pal = self.palette
        w, h = float(self.width()), float(self.height())
        p.fillRect(self.rect(), _qcolor(pal.bg_canvas))
        # Ultra-quiet top-center horizon bloom tinted to the active OS accent (4% dark / 3% light)
        acc = _qcolor(pal.accent)
        cx, cy = w * 0.56, -h * 0.08
        rad = max(w, h) * 0.62
        grad = QRadialGradient(QPointF(cx, cy), rad)
        alpha = 14 if pal.mode == 'dark' else 10
        grad.setColorAt(0.0, QColor(acc.red(), acc.green(), acc.blue(), alpha))
        grad.setColorAt(0.55, QColor(acc.red(), acc.green(), acc.blue(), alpha // 3))
        grad.setColorAt(1.0, QColor(acc.red(), acc.green(), acc.blue(), 0))
        p.setPen(Qt.NoPen)
        p.setBrush(grad)
        p.drawRect(self.rect())
        p.end()


def _dot_icon(color_hex: str, size: int = 10) -> QIcon:
    dpr = 2
    pm = QPixmap(size * dpr, size * dpr)
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing, True)
    c = _qcolor(color_hex)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(c.red(), c.green(), c.blue(), 55))
    p.drawEllipse(QRectF(0.5, 0.5, size - 1.0, size - 1.0))
    p.setBrush(c)
    p.drawEllipse(QRectF(2.0, 2.0, size - 4.0, size - 4.0))
    p.end()
    return QIcon(pm)


class PowerDial(QPushButton):
    """Machined double-bezel concentric power instrument with interpolated physics."""

    def __init__(self, palette: theme.ThemePalette = theme.DEFAULT_PALETTE):
        super().__init__()
        self.palette = palette
        self.active = False
        self._connect_label = i18n.tr('home.power.connect', 'ru')
        self._disconnect_label = i18n.tr('home.power.disconnect', 'ru')
        self._a11y_on = i18n.tr('home.power.a11y_on', 'ru')
        self._a11y_off = i18n.tr('home.power.a11y_off', 'ru')
        self.setFixedSize(292, 292)
        self.setMouseTracking(True)
        self._pulse_started = 0.0
        self._animation_started = time.monotonic()
        self._last_frame = self._animation_started
        self._hover_t = 0.0
        self._press_t = 0.0
        self._active_t = 0.0
        self._cursor_angle = -math.pi / 4.0
        self._animation_timer = QTimer(self)
        self._animation_timer.setInterval(33)
        self._animation_timer.timeout.connect(self.update)
        self._animation_timer.start()
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName(self._a11y_on)

    def mouseMoveEvent(self, event):
        pos = event.position()
        dx = pos.x() - self.width() / 2.0
        dy = pos.y() - self.height() / 2.0
        if dx * dx + dy * dy > 16.0:
            self._cursor_angle = math.atan2(dy, dx)
        super().mouseMoveEvent(event)

    def set_palette(self, palette: theme.ThemePalette):
        self.palette = palette
        self.update()

    def set_labels(self, connect_text: str, disconnect_text: str, a11y_on: str | None = None, a11y_off: str | None = None):
        self._connect_label = connect_text
        self._disconnect_label = disconnect_text
        if a11y_on:
            self._a11y_on = a11y_on
        if a11y_off:
            self._a11y_off = a11y_off
        self.setAccessibleName(self._a11y_off if self.active else self._a11y_on)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        pal = self.palette
        now = time.monotonic()
        dt = min(0.08, max(0.001, now - self._last_frame))
        self._last_frame = now
        elapsed = now - self._animation_started

        # Smooth eased interpolation (never snaps abruptly)
        target_hover = 1.0 if (self.underMouse() and self.isEnabled()) else 0.0
        target_press = 1.0 if (self.isDown() and self.isEnabled()) else 0.0
        target_active = 1.0 if self.active else 0.0
        k = min(1.0, dt * 11.0)
        self._hover_t += (target_hover - self._hover_t) * k
        self._press_t += (target_press - self._press_t) * min(1.0, dt * 18.0)
        self._active_t += (target_active - self._active_t) * min(1.0, dt * 7.5)

        cx, cy = self.width() / 2.0, self.height() / 2.0
        acc = _qcolor(pal.accent)
        is_dark = pal.mode == 'dark'

        # Double-bezel machined outer housing ring
        bezel_r = 138.0
        bezel_rect = QRectF(cx - bezel_r, cy - bezel_r, bezel_r * 2.0, bezel_r * 2.0)
        housing = QLinearGradient(cx, cy - bezel_r, cx, cy + bezel_r)
        if is_dark:
            housing.setColorAt(0.0, QColor(255, 255, 255, 14))
            housing.setColorAt(0.5, QColor(20, 20, 25, 120))
            housing.setColorAt(1.0, QColor(0, 0, 0, 70))
        else:
            housing.setColorAt(0.0, QColor(255, 255, 255, 210))
            housing.setColorAt(1.0, QColor(15, 23, 42, 16))
        p.setPen(QPen(_qcolor(pal.border), 1.0))
        p.setBrush(housing)
        p.drawEllipse(bezel_rect)

        # Subtle cursor-tracking specular glint along the machined bezel rim
        if self._hover_t > 0.02:
            gx = cx + bezel_r * 0.88 * math.cos(self._cursor_angle)
            gy = cy + bezel_r * 0.88 * math.sin(self._cursor_angle)
            glint = QRadialGradient(QPointF(gx, gy), 72.0)
            glint_alpha = int((36 if is_dark else 26) * self._hover_t)
            glint.setColorAt(0.0, QColor(acc.red(), acc.green(), acc.blue(), glint_alpha))
            glint.setColorAt(1.0, QColor(acc.red(), acc.green(), acc.blue(), 0))
            p.setPen(Qt.NoPen)
            p.setBrush(glint)
            p.drawEllipse(bezel_rect)

        # Contained instrument accent glow strictly inside the orbital housing when connected
        if self._active_t > 0.01 and self.isEnabled():
            inner_halo = QRadialGradient(QPointF(cx, cy), 116.0)
            peak = int((38 if is_dark else 26) * self._active_t)
            inner_halo.setColorAt(0.0, QColor(acc.red(), acc.green(), acc.blue(), peak))
            inner_halo.setColorAt(0.72, QColor(acc.red(), acc.green(), acc.blue(), peak // 3))
            inner_halo.setColorAt(1.0, QColor(acc.red(), acc.green(), acc.blue(), 0))
            p.setPen(Qt.NoPen)
            p.setBrush(inner_halo)
            p.drawEllipse(QRectF(cx - 116, cy - 116, 232, 232))

        # 60 precision instrument calibration ticks (12 major ticks illuminate subtly when active)
        minor_pen = QPen(_qcolor(pal.border), 1.0)
        major_col = QColor(acc.red(), acc.green(), acc.blue(), int(90 + 115 * self._active_t)) if (self.isEnabled() and self._active_t > 0.05) else _qcolor(pal.border_strong)
        major_pen = QPen(major_col, 1.4)
        for i in range(60):
            angle = math.radians(i * 6.0 - 90.0)
            is_major = (i % 5 == 0)
            r_in = 120.0 if is_major else 124.0
            r_out = 130.0
            p.setPen(major_pen if is_major else minor_pen)
            p.drawLine(
                QPointF(cx + r_in * math.cos(angle), cy + r_in * math.sin(angle)),
                QPointF(cx + r_out * math.cos(angle), cy + r_out * math.sin(angle)),
            )

        # Twin concentric telemetry sonar rings on state toggle
        if self._pulse_started:
            pulse_elapsed = now - self._pulse_started
            if 0.0 <= pulse_elapsed < 1.35:
                for delay, width_px in ((0.0, 1.8), (0.24, 1.1)):
                    local = pulse_elapsed - delay
                    if 0.0 <= local < 1.05:
                        phase = local / 1.05
                        eased = 1.0 - (1.0 - phase) ** 3
                        radius = 88.0 + 48.0 * eased
                        alpha = int(175 * (1.0 - phase))
                        p.setPen(QPen(_qcolor(pal.accent, alpha), width_px))
                        p.setBrush(Qt.NoBrush)
                        p.drawEllipse(QRectF(cx - radius, cy - radius, radius * 2.0, radius * 2.0))
            elif pulse_elapsed >= 1.35:
                self._pulse_started = 0.0

        # Recessed orbital track
        orbit_r = 106.0
        orbit_rect = QRectF(cx - orbit_r, cy - orbit_r, orbit_r * 2.0, orbit_r * 2.0)
        p.setPen(QPen(_qcolor(pal.border_strong), 1.5))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(orbit_rect)

        # Smooth rotating orbital telemetry arc
        speed = 16.0 + 26.0 * self._active_t
        span_deg = 48.0 + 48.0 * self._active_t
        start_deg = (-elapsed * speed) % 360.0
        arc_alpha = int(115 + 140 * self._active_t) if self.isEnabled() else 120
        arc_color = _qcolor(pal.accent, arc_alpha) if self.isEnabled() else _qcolor(pal.border_strong, 140)
        arc_pen = QPen(arc_color, 2.2 + 1.0 * self._active_t)
        arc_pen.setCapStyle(Qt.RoundCap)
        p.setPen(arc_pen)
        p.drawArc(orbit_rect, int(round(start_deg * 16)), int(round(span_deg * 16)))

        # Crisp leading beacon dot
        lead_deg = start_deg + span_deg
        lead_rad = math.radians(lead_deg)
        dot_x = cx + orbit_r * math.cos(lead_rad)
        dot_y = cy - orbit_r * math.sin(lead_rad)
        p.setPen(Qt.NoPen)
        if self.isEnabled() and self._active_t > 0.1:
            p.setBrush(QColor(acc.red(), acc.green(), acc.blue(), int(70 * self._active_t)))
            p.drawEllipse(QRectF(dot_x - 6.5, dot_y - 6.5, 13.0, 13.0))
        p.setBrush(arc_color)
        dot_r = 2.5 + 1.0 * self._active_t
        p.drawEllipse(QRectF(dot_x - dot_r, dot_y - dot_r, dot_r * 2.0, dot_r * 2.0))

        # Inner machined center disc with subtle press scale (0.97 when pressed)
        scale = 1.0 - 0.03 * self._press_t + 0.012 * self._hover_t * (1.0 - self._press_t)
        p.save()
        p.translate(cx, cy)
        p.scale(scale, scale)
        p.translate(-cx, -cy)

        disc_r = 85.0
        disc_rect = QRectF(cx - disc_r, cy - disc_r, disc_r * 2.0, disc_r * 2.0)
        # Soft ambient contact shadow
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(0, 0, 0, 22 if pal.mode == 'light' else 95))
        p.drawEllipse(disc_rect.translated(0.0, 3.0))

        # Tactile recessed metallic/glass surface fill
        fill_grad = QLinearGradient(cx, cy - disc_r, cx, cy + disc_r)
        if not self.isEnabled():
            fill_grad.setColorAt(0.0, _qcolor(pal.bg_sidebar))
            fill_grad.setColorAt(1.0, _qcolor(pal.bg_sidebar))
            ring = _qcolor(pal.border)
        else:
            top_c = _qcolor(pal.bg_hover if self._hover_t > 0.5 else pal.bg_raised)
            bot_c = _qcolor(pal.bg_card)
            fill_grad.setColorAt(0.0, top_c)
            fill_grad.setColorAt(1.0, bot_c)
            if self.active:
                ring = _qcolor(pal.accent_hover if self._hover_t > 0.4 else pal.accent)
            elif self._hover_t > 0.35:
                ring = _qcolor(pal.accent)
            else:
                ring = _qcolor(pal.border_strong)

        p.setBrush(fill_grad)
        p.setPen(QPen(ring, 2.0))
        p.drawEllipse(disc_rect)

        # Inner specular hairline bevel (Double-Bezel detail)
        inner_bezel = QRectF(cx - disc_r + 2.5, cy - disc_r + 2.5, (disc_r - 2.5) * 2.0, (disc_r - 2.5) * 2.0)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(255, 255, 255, 22 if is_dark else 160), 1.0))
        p.drawArc(inner_bezel, 35 * 16, 110 * 16)

        # Crisp vector power glyph
        if not self.isEnabled():
            glyph_color = _qcolor(pal.text_muted)
            label_color = _qcolor(pal.text_muted)
        elif self.active:
            glyph_color = _qcolor(pal.accent)
            label_color = _qcolor(pal.text_primary)
        else:
            glyph_color = _qcolor(pal.text_primary)
            label_color = _qcolor(pal.text_primary)

        glyph_pen = QPen(glyph_color, 4.0)
        glyph_pen.setCapStyle(Qt.RoundCap)
        p.setPen(glyph_pen)
        p.setBrush(Qt.NoBrush)
        p.drawArc(QRectF(cx - 24.0, cy - 32.0, 48.0, 48.0), 130 * 16, 280 * 16)
        p.drawLine(QPointF(cx, cy - 39.0), QPointF(cx, cy - 11.0))

        # Centered label
        font = QFont()
        font.setPixelSize(13)
        font.setWeight(QFont.Medium)
        p.setFont(font)
        p.setPen(label_color)
        label = self._disconnect_label if self.active else self._connect_label
        p.drawText(QRectF(cx - 72.0, cy + 32.0, 144.0, 24.0), Qt.AlignCenter, label)
        p.restore()

        # Keyboard focus ring
        if self.hasFocus():
            p.setPen(QPen(_qcolor(pal.accent), 2.0))
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QRectF(cx - 142, cy - 142, 284, 284))

        p.end()

    def set_active(self, active):
        changed = self.active != bool(active)
        self.active = bool(active)
        self.setAccessibleName(self._a11y_off if self.active else self._a11y_on)
        if changed:
            self._pulse_started = time.monotonic()
        self.update()


class Window(QMainWindow):
    def __init__(self, *, theme_override: str | None = None, lang_override: str | None = None, initial_page: int | None = None):
        super().__init__()
        self.setWindowTitle('zhub')
        self.resize(1320, 860)
        self.setMinimumSize(1080, 740)

        self.tasks = []
        self.state = {}
        self.polling = False
        self.inflight = False
        self.mode = 'zapret'
        self.loaded = False
        self.apps = installed_apps()
        self.app_rows = []
        self.network_check_running = False
        self.backup_running = False
        self.favorites = set()
        self.preferences_dirty = False
        self.preferences_initialized = False
        self.notification_snapshot = None
        self._page_headers: list[tuple[QLabel, QLabel, str, str]] = []
        self._dividers: list[QFrame] = []
        self._accent_swatch_buttons: list[tuple[QPushButton, str, str]] = []
        self._local_winws_info: dict | None = None

        # Configurator state
        self._zapret_cfg = zapret_config.ZapretConfig()
        self._zapret_loaded = False
        self._zapret_syncing = False
        self._zapret_fake_bins: list[str] = zapret_config.list_fake_bins()
        self._zapret_custom_domains_list: list[str] = []
        self._zapret_exclude_domains_list: list[str] = []

        # Persistent UI-local settings
        self.weather_settings = QSettings('Zhub', 'Zhub')
        saved_lang_pref = str(self.weather_settings.value('ui/language', 'ru') or 'ru')
        self.lang_pref = lang_override if lang_override in (*i18n.SUPPORTED_LANGUAGES, 'auto') else saved_lang_pref
        self.lang = i18n.resolve_language(self.lang_pref)

        saved_theme_mode = str(self.weather_settings.value('ui/theme_mode', 'auto') or 'auto')
        if saved_theme_mode not in ('auto', 'dark', 'light'):
            saved_theme_mode = 'auto'
        self.theme_mode_pref = theme_override if theme_override in ('dark', 'light', 'auto') else saved_theme_mode

        saved_accent_source = str(self.weather_settings.value('ui/accent_source', 'auto') or 'auto')
        if saved_accent_source not in ('auto', 'custom'):
            saved_accent_source = 'auto'
        self.accent_source_pref = saved_accent_source
        self.custom_accent_pref = theme.normalize_hex(str(self.weather_settings.value('ui/custom_accent', '') or '')) or theme.DEFAULT_ACCENT

        qt_app = QApplication.instance()
        self.detected_theme = theme.detect_system_theme(qpalette=qt_app.palette() if qt_app else None)
        self.palette = theme.build_palette(
            mode=self.theme_mode_pref,
            accent_source=self.accent_source_pref,
            custom_accent=self.custom_accent_pref,
            detected=self.detected_theme,
        )

        root = RootCanvas(self.palette)
        self._root_canvas = root
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)

        # ------------------------------------------------------------------
        # Sidebar (236px, weatherSurface=True, weatherRadius=16)
        # ------------------------------------------------------------------
        sidebar = QWidget()
        sidebar.setObjectName('sidebar')
        sidebar.setProperty('weatherSurface', True)
        sidebar.setProperty('weatherRadius', 16)
        sidebar.setFixedWidth(236)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(16, 20, 16, 16)
        side.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(8)
        self.brand_mark = BrandMark(self.palette)
        brand_row.addWidget(self.brand_mark)
        self.brand_label = QLabel(self.t('app.brand'))
        self.brand_label.setObjectName('brand')
        brand_row.addWidget(self.brand_label)
        brand_row.addStretch()
        self.status_dot = StatusDot(self.palette.text_muted)
        brand_row.addWidget(self.status_dot)
        side.addLayout(brand_row)

        self.tagline_label = QLabel(self.t('app.tagline'))
        self.tagline_label.setObjectName('subtitle')
        self.tagline_label.setWordWrap(True)
        side.addWidget(self.tagline_label)
        side.addSpacing(12)

        self.nav = QListWidget()
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setIconSize(QSize(16, 16))
        self.nav.setSpacing(2)
        for key, _icon_name in NAV_ITEMS:
            item = QListWidgetItem(self.t(key))
            item.setSizeHint(QSize(0, 36))
            self.nav.addItem(item)
        side.addWidget(self.nav, 1)

        side.addWidget(self._divider())
        self.detailed_mode = QCheckBox(self.t('app.detailed_mode'))
        self.detailed_mode.setAccessibleName(self.t('app.detailed_mode_a11y'))
        side.addWidget(self.detailed_mode)
        self.save_prefs_button = self.button(side, self.t('app.save_prefs'), self.save_preferences)
        self.save_prefs_button.setToolTip(self.t('app.save_prefs_tip'))
        self.connection = QLabel(self.t('app.conn.connecting'))
        self.connection.setObjectName('subtitle')
        self.connection.setWordWrap(True)
        side.addWidget(self.connection)

        layout.addWidget(sidebar)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.nav.currentRowChanged.connect(self.navigate)
        self.detailed_mode.toggled.connect(self.view_mode_changed)

        # ------------------------------------------------------------------
        # Page 0: Home
        # ------------------------------------------------------------------
        page = self.page('home.title', 'home.subtitle')

        home_actions = QHBoxLayout()
        home_actions.setSpacing(8)
        self.diagnose_button = self.button(home_actions, self.t('home.action.diagnose'), self.check_installation)
        self.undo_button = self.button(home_actions, self.t('home.action.undo'), lambda: self.call('undo_strategy'))
        self.network_button = self.button(home_actions, self.t('home.action.network'), self.check_network)
        home_actions.addStretch()
        page.addLayout(home_actions)

        self.banner = QLabel()
        self.banner.setObjectName('note')
        self.banner.setProperty('weatherSurface', True)
        self.banner.setProperty('weatherRadius', 12)
        self.banner.setWordWrap(True)
        page.addWidget(self.banner)

        body = QHBoxLayout()
        body.setSpacing(20)
        center = QVBoxLayout()
        center.setSpacing(12)
        body.addLayout(center, 1)

        seg_wrap = QHBoxLayout()
        seg_wrap.setContentsMargins(0, 0, 0, 0)
        segment = QFrame()
        segment.setObjectName('segment')
        segment.setProperty('weatherSurface', True)
        segment.setProperty('weatherRadius', 12)
        segment.setMaximumWidth(340)
        modes = QHBoxLayout(segment)
        modes.setContentsMargins(4, 4, 4, 4)
        modes.setSpacing(4)
        self.mode_buttons = {}
        for key, label_key in [('zapret', 'home.mode.zapret'), ('vpn', 'home.mode.vpn')]:
            b = QPushButton(self.t(label_key))
            b.setObjectName('mode')
            b.setCheckable(True)
            b.setMinimumWidth(120)
            b.clicked.connect(lambda _, k=key: self.select_mode(k))
            self.mode_buttons[key] = b
            modes.addWidget(b)
        seg_wrap.addStretch()
        seg_wrap.addWidget(segment)
        seg_wrap.addStretch()
        center.addLayout(seg_wrap)
        center.addStretch(1)

        self.status_label = QLabel(self.t('home.status.disconnected'))
        self.status_label.setObjectName('status')
        self.status_label.setAlignment(Qt.AlignCenter)
        center.addWidget(self.status_label)

        dial_row = QHBoxLayout()
        dial_row.addStretch()
        self.power = PowerDial(self.palette)
        self.power.clicked.connect(self.power_clicked)
        dial_row.addWidget(self.power)
        dial_row.addStretch()
        center.addLayout(dial_row)

        self.power_hint = QLabel()
        self.power_hint.setObjectName('subtitle')
        self.power_hint.setAlignment(Qt.AlignCenter)
        self.power_hint.setWordWrap(True)
        center.addWidget(self.power_hint)

        # Quiet 3-metric live telemetry strip (real service state, tabular mono)
        metric_wrap = QHBoxLayout()
        metric_wrap.addStretch()
        self.metric_strip = QFrame()
        self.metric_strip.setObjectName('metricStrip')
        self.metric_strip.setProperty('weatherSurface', True)
        self.metric_strip.setProperty('weatherRadius', 12)
        self.metric_strip.setMinimumWidth(420)
        self.metric_strip.setMaximumWidth(540)
        ms = QHBoxLayout(self.metric_strip)
        ms.setContentsMargins(16, 12, 16, 12)
        ms.setSpacing(16)

        def _metric_col(title_key: str):
            col = QVBoxLayout()
            col.setSpacing(4)
            lbl = QLabel(self.t(title_key))
            lbl.setObjectName('metricLabel')
            val = QLabel('—')
            val.setObjectName('metricValue')
            col.addWidget(lbl)
            col.addWidget(val)
            return col, lbl, val

        c1, self.metric_strategy_lbl, self.metric_strategy_val = _metric_col('home.metric.strategy')
        c2, self.metric_health_lbl, self.metric_health_val = _metric_col('home.metric.health')
        c3, self.metric_latency_lbl, self.metric_latency_val = _metric_col('home.metric.latency')
        ms.addLayout(c1, 2)
        ms.addLayout(c2, 1)
        ms.addLayout(c3, 1)
        metric_wrap.addWidget(self.metric_strip)
        metric_wrap.addStretch()
        center.addLayout(metric_wrap)

        srv_wrap = QHBoxLayout()
        srv_wrap.addStretch()
        self.server_box = QFrame()
        self.server_box.setObjectName('card')
        self.server_box.setProperty('weatherSurface', True)
        self.server_box.setProperty('weatherRadius', 12)
        self.server_box.setMinimumWidth(320)
        self.server_box.setMaximumWidth(380)
        v = QVBoxLayout(self.server_box)
        v.setContentsMargins(16, 12, 16, 12)
        v.setSpacing(8)
        self.vpn_server_label = QLabel(self.t('home.vpn_server'))
        self.vpn_server_label.setObjectName('subtitle')
        v.addWidget(self.vpn_server_label)
        self.home_servers = QComboBox()
        self.home_servers.setMinimumHeight(36)
        v.addWidget(self.home_servers)
        self.add_server_home_button = self.button(v, self.t('home.vpn_add_server'), lambda: self.nav.setCurrentRow(3))
        self.home_vpn_win_note = QLabel(self.t('vpn.windows_unsupported'))
        self.home_vpn_win_note.setObjectName('subtitle')
        self.home_vpn_win_note.setWordWrap(True)
        self.home_vpn_win_note.setVisible(platform_compat.IS_WINDOWS)
        v.addWidget(self.home_vpn_win_note)
        srv_wrap.addWidget(self.server_box)
        srv_wrap.addStretch()
        center.addLayout(srv_wrap)
        center.addStretch(1)

        # Right Auto-Check Rail (304px, weatherSurface=True, weatherRadius=16)
        rail = QFrame()
        rail.setObjectName('rail')
        rail.setProperty('weatherSurface', True)
        rail.setProperty('weatherRadius', 16)
        rail.setFixedWidth(304)
        r = QVBoxLayout(rail)
        r.setContentsMargins(16, 16, 16, 16)
        r.setSpacing(8)

        rail_hdr = QHBoxLayout()
        rail_hdr.setContentsMargins(0, 0, 0, 0)
        rail_hdr.setSpacing(8)
        self.rail_title = QLabel(self.t('home.rail.title'))
        self.rail_title.setObjectName('railTitle')
        rail_hdr.addWidget(self.rail_title)
        rail_hdr.addStretch()
        self.schedule_pill = QLabel(self.t('home.rail.schedule_off'))
        self.schedule_pill.setObjectName('pill')
        rail_hdr.addWidget(self.schedule_pill)
        r.addLayout(rail_hdr)

        self.auto_status = QLabel()
        self.auto_status.setWordWrap(True)
        r.addWidget(self.auto_status)

        self.next_check = QLabel()
        self.next_check.setObjectName('subtitle')
        self.next_check.setWordWrap(True)
        r.addWidget(self.next_check)

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        r.addWidget(self.progress)

        self.scan_label = QLabel()
        self.scan_label.setObjectName('subtitle')
        self.scan_label.setWordWrap(True)
        r.addWidget(self.scan_label)

        self.check_button = self.button(r, self.t('home.rail.check_now'), lambda: self.call('check'), True)
        self.quick_scan_button = self.button(r, self.t('home.rail.quick_scan'), lambda: self.call('failover', force=True, quick=True))
        self.scan_button = self.button(r, self.t('home.rail.full_scan'), lambda: self.call('failover', force=True))
        self.cancel_button = self.button(r, self.t('home.rail.cancel_scan'), lambda: self.call('cancel'))
        self.cancel_button.setObjectName('danger')
        self.cancel_button.setVisible(False)

        r.addWidget(self._divider())

        self.current_strategy_heading = QLabel(self.t('home.rail.current_strategy'))
        self.current_strategy_heading.setObjectName('subtitle')
        r.addWidget(self.current_strategy_heading)
        self.current_strategy = QLabel(self.t('home.rail.strategy_unknown'))
        self.current_strategy.setWordWrap(True)
        r.addWidget(self.current_strategy)
        self.last_check = QLabel(self.t('home.rail.never_checked'))
        self.last_check.setObjectName('subtitle')
        self.last_check.setWordWrap(True)
        r.addWidget(self.last_check)

        r.addWidget(self._divider())

        self.favorites_title = QLabel(self.t('home.rail.favorites_title'))
        self.favorites_title.setObjectName('railTitle')
        r.addWidget(self.favorites_title)
        self.favorite_services_list = QListWidget()
        self.favorite_services_list.setObjectName('favoriteServices')
        self.favorite_services_list.setAccessibleName(self.t('home.rail.favorites_a11y'))
        self.favorite_services_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.favorite_services_list.setTextElideMode(Qt.ElideRight)
        self.favorite_services_list.setMinimumHeight(84)
        self.favorite_services_list.setMaximumHeight(116)
        r.addWidget(self.favorite_services_list)
        self.favorite_services_list.itemSelectionChanged.connect(self.update_favorite_service_button)
        self.favorite_service_check_button = self.button(r, self.t('home.rail.check_service'), self.check_selected_favorite_service)
        r.addStretch()

        body.addWidget(rail)
        page.addLayout(body, 1)

        # ------------------------------------------------------------------
        # Page 1: Services
        # ------------------------------------------------------------------
        page = self.page('services.title', 'services.subtitle')
        monitor_card = QFrame()
        monitor_card.setObjectName('card')
        monitor_card.setProperty('weatherSurface', True)
        monitor_card.setProperty('weatherRadius', 12)
        monitor_card.setProperty('weatherKey', 'services-monitor-card')
        mc = QVBoxLayout(monitor_card)
        mc.setContentsMargins(16, 12, 16, 12)
        mc.setSpacing(8)

        auto_row = QHBoxLayout()
        auto_row.setSpacing(12)
        self.auto = QCheckBox(self.t('services.auto_check'))
        self.auto.setAccessibleName(self.t('services.auto_check_a11y'))
        self.auto.toggled.connect(self._sync_interval_enabled)
        auto_row.addWidget(self.auto)
        auto_row.addStretch()
        self.interval_label = QLabel(self.t('interval.label'))
        self.interval_label.setObjectName('subtitle')
        auto_row.addWidget(self.interval_label)
        self.interval_preset = QComboBox()
        self.interval_preset.setMinimumWidth(116)
        for mins, key in INTERVAL_PRESETS:
            self.interval_preset.addItem(self.t(key), mins)
        self.interval_preset.setCurrentIndex(2)  # 60 min
        self.interval_preset.currentIndexChanged.connect(self._on_interval_preset_changed)
        auto_row.addWidget(self.interval_preset)
        self.interval_minutes = QSpinBox()
        self.interval_minutes.setRange(5, 1440)
        self.interval_minutes.setValue(60)
        self.interval_minutes.setSuffix(self.t('interval.custom_suffix'))
        self.interval_minutes.setMinimumWidth(96)
        self.interval_minutes.valueChanged.connect(self._on_interval_spin_changed)
        auto_row.addWidget(self.interval_minutes)
        mc.addLayout(auto_row)

        opts_row = QHBoxLayout()
        opts_row.setSpacing(16)
        self.auto_strategy = QCheckBox(self.t('services.auto_strategy'))
        self.auto_strategy.setAccessibleName(self.t('services.auto_strategy_a11y'))
        opts_row.addWidget(self.auto_strategy)
        self.notify_failures = QCheckBox(self.t('services.notifications'))
        opts_row.addWidget(self.notify_failures)
        opts_row.addStretch()
        mc.addLayout(opts_row)

        self.auto_note = QLabel(self.t('services.auto_note'))
        self.auto_note.setObjectName('subtitle')
        self.auto_note.setWordWrap(True)
        mc.addWidget(self.auto_note)
        page.addWidget(monitor_card)

        service_filters = QHBoxLayout()
        service_filters.setSpacing(8)
        self.services_search = QLineEdit()
        self.services_search.setClearButtonEnabled(True)
        self.services_search.setPlaceholderText(self.t('services.search'))
        self.services_search.setAccessibleName(self.t('services.search_a11y'))
        self.services_search.textChanged.connect(self.filter_services)
        service_filters.addWidget(self.services_search, 2)
        self.service_filter = QComboBox()
        self.service_filter.addItems([
            self.t('services.filter_all'),
            self.t('services.filter_failed'),
            self.t('services.filter_untested'),
        ])
        self.service_filter.setAccessibleName(self.t('services.filter_a11y'))
        self.service_filter.currentIndexChanged.connect(self.filter_services)
        service_filters.addWidget(self.service_filter, 1)
        page.addLayout(service_filters)

        self.service_summary = QLabel()
        self.service_summary.setObjectName('subtitle')
        self.service_summary.setAccessibleName(self.t('services.summary_a11y'))
        page.addWidget(self.service_summary)

        self.services = self.table([
            self.t('services.col.check'),
            self.t('services.col.favorite'),
            self.t('services.col.service'),
            self.t('services.col.endpoints'),
            self.t('services.col.result'),
        ])
        self.services.setProperty('weatherSurface', True)
        hdr = self.services.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.Fixed)
        hdr.setSectionResizeMode(1, QHeaderView.Fixed)
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        hdr.setSectionResizeMode(3, QHeaderView.Fixed)
        hdr.setSectionResizeMode(4, QHeaderView.Fixed)
        self.services.setColumnWidth(0, 96)
        self.services.setColumnWidth(1, 100)
        self.services.setColumnWidth(3, 84)
        self.services.setColumnWidth(4, 176)
        page.addWidget(self.services, 1)
        self.services.itemChanged.connect(self.update_favorite_services)

        srv_actions = QHBoxLayout()
        srv_actions.setSpacing(8)
        self.retry_failed_button = self.button(srv_actions, self.t('services.retry_failed'), lambda: self.call('check_failed'))
        self.save_monitor_button = self.button(srv_actions, self.t('services.save'), self.save_services, True)
        srv_actions.addStretch()
        page.addLayout(srv_actions)

        # ------------------------------------------------------------------
        # Page 2: Strategies
        # ------------------------------------------------------------------
        page = self.page('strategies.title', 'strategies.subtitle')
        preset_filters = QHBoxLayout()
        preset_filters.setSpacing(8)
        self.strategy_search = QLineEdit()
        self.strategy_search.setClearButtonEnabled(True)
        self.strategy_search.setPlaceholderText(self.t('strategies.search'))
        self.strategy_search.setAccessibleName(self.t('strategies.search_a11y'))
        self.strategy_search.textChanged.connect(self.filter_strategies)
        preset_filters.addWidget(self.strategy_search, 2)
        self.favorite_filter = QComboBox()
        self.favorite_filter.addItems([self.t('strategies.filter_all'), self.t('strategies.filter_fav')])
        self.favorite_filter.currentIndexChanged.connect(self.filter_strategies)
        preset_filters.addWidget(self.favorite_filter, 1)
        self.favorite_button = self.button(preset_filters, self.t('strategies.fav_add'), self.toggle_favorite)
        page.addLayout(preset_filters)

        self.presets = self.table([
            self.t('strategies.col.name'),
            self.t('strategies.col.available'),
            self.t('strategies.col.median'),
            self.t('strategies.col.result'),
        ])
        self.presets.setProperty('weatherSurface', True)
        page.addWidget(self.presets, 1)
        self.presets.itemSelectionChanged.connect(self.update_favorite_button)

        strat_row = QHBoxLayout()
        strat_row.setSpacing(8)
        self.check_selected_strategy_btn = self.button(strat_row, self.t('strategies.check_selected'), self.select_strategy)
        self.quick_scan_strategy_btn = self.button(strat_row, self.t('strategies.quick_scan'), lambda: self.call('failover', force=True, quick=True))
        self.check_all_strategies_btn = self.button(strat_row, self.t('strategies.check_all'), lambda: self.call('failover', force=True), True)
        strat_row.addStretch()
        self.delete_custom_strategy_btn = self.button(strat_row, self.t('strategies.delete_custom'), self.delete_custom_strategy)
        self.delete_custom_strategy_btn.setObjectName('danger')
        self.delete_custom_strategy_btn.setEnabled(False)
        page.addLayout(strat_row)

        # ------------------------------------------------------------------
        # Page 3: VPN Servers
        # ------------------------------------------------------------------
        page = self.page('vpn.title', 'vpn.subtitle')
        self.vpn_platform_note = QLabel(self.t('vpn.windows_unsupported'))
        self.vpn_platform_note.setObjectName('note')
        self.vpn_platform_note.setWordWrap(True)
        self.vpn_platform_note.setVisible(platform_compat.IS_WINDOWS)
        page.addWidget(self.vpn_platform_note)

        self.link = QLineEdit()
        self.link.setEchoMode(QLineEdit.PasswordEchoOnEdit)
        self.link.setPlaceholderText(self.t('vpn.link_placeholder'))
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.link, 1)
        self.add_vpn_button = self.button(row, self.t('vpn.add'), self.add_link, True)
        page.addLayout(row)

        self.vpns = self.table([
            self.t('vpn.col.server'),
            self.t('vpn.col.protocol'),
            self.t('vpn.col.state'),
            self.t('vpn.col.ping'),
        ])
        self.vpns.setProperty('weatherSurface', True)
        page.addWidget(self.vpns, 1)
        self.vpns.itemSelectionChanged.connect(self.update_ping_button)

        self.ping_note = QLabel(self.t('vpn.ping.note'))
        self.ping_note.setObjectName('subtitle')
        self.ping_note.setWordWrap(True)
        page.addWidget(self.ping_note)

        vpn_row = QHBoxLayout()
        vpn_row.setSpacing(8)
        self.connect_vpn_button = self.button(vpn_row, self.t('vpn.connect'), self.connect_vpn, True)
        self.ping_vpn_button = self.button(vpn_row, self.t('vpn.ping_selected'), self.ping_vpn)
        self.delete_vpn_button = self.button(vpn_row, self.t('vpn.delete'), self.delete_vpn)
        vpn_row.addStretch()
        self.export_backup_button = self.button(vpn_row, self.t('vpn.export_backup'), self.export_backup)
        self.import_backup_button = self.button(vpn_row, self.t('vpn.import_backup'), self.import_backup)
        page.addLayout(vpn_row)

        # ------------------------------------------------------------------
        # Page 4: Applications
        # ------------------------------------------------------------------
        page = self.page('apps.title', 'apps.subtitle')
        app_top = QHBoxLayout()
        app_top.setSpacing(12)
        self.default_route_label = QLabel(self.t('apps.default_label'))
        self.default_route_label.setObjectName('subtitle')
        app_top.addWidget(self.default_route_label)
        self.default_route = QComboBox()
        self.default_route.addItems([self.t('apps.route.vpn'), self.t('apps.route.direct')])
        self.default_route.setMinimumWidth(160)
        app_top.addWidget(self.default_route)
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setPlaceholderText(self.t('apps.search'))
        self.search.textChanged.connect(self.filter_apps)
        app_top.addWidget(self.search, 1)
        page.addLayout(app_top)

        self.apps_table = self.table([self.t('apps.col.app'), self.t('apps.col.route')])
        self.apps_table.setProperty('weatherSurface', True)
        self.apps_table.setIconSize(QSize(24, 24))
        page.addWidget(self.apps_table, 1)

        self.apps_note = QLabel(self.t('apps.note'))
        self.apps_note.setObjectName('subtitle')
        self.apps_note.setWordWrap(True)
        page.addWidget(self.apps_note)

        apps_row = QHBoxLayout()
        apps_row.setSpacing(8)
        self.reload_apps_button = self.button(apps_row, self.t('apps.reload'), self.reload_apps)
        self.save_rules_button = self.button(apps_row, self.t('apps.save'), self.save_rules, True)
        apps_row.addStretch()
        page.addLayout(apps_row)

        # ------------------------------------------------------------------
        # Page 5: History
        # ------------------------------------------------------------------
        page = self.page('history.title', 'history.subtitle')
        self.history = self.table([
            self.t('history.col.time'),
            self.t('history.col.event'),
            self.t('history.col.before'),
            self.t('history.col.after'),
        ])
        self.history.setProperty('weatherSurface', True)
        self.history.setWordWrap(True)
        self.history.setMinimumHeight(260)
        page.addWidget(self.history, 1)

        self.history_detail = QLabel(self.t('history.select_hint'))
        self.history_detail.setObjectName('note')
        self.history_detail.setProperty('weatherSurface', True)
        self.history_detail.setProperty('weatherRadius', 12)
        self.history_detail.setWordWrap(True)
        page.addWidget(self.history_detail)
        self.history.cellClicked.connect(self.show_history_comparison)

        hist_row = QHBoxLayout()
        hist_row.setSpacing(8)
        self.copy_diag_button = self.button(hist_row, self.t('history.copy_diag'), self.copy_diagnostics)
        hist_row.addStretch()
        page.addLayout(hist_row)

        # ------------------------------------------------------------------
        # Page 6: Zapret Configurator (Nav Row 6, always visible)
        # ------------------------------------------------------------------
        self._build_zapret_config_page()

        # ------------------------------------------------------------------
        # Page 7: Settings (Nav Row 7)
        # ------------------------------------------------------------------
        self._build_settings_page()

        # Weather overlay & settings restore
        saved_weather = self.weather_settings.value('weather/mode', 'off')
        if saved_weather not in WEATHER_MODES:
            saved_weather = 'off'
        self.weather_mode.setCurrentIndex(max(0, self.weather_mode.findData(saved_weather)))
        self.weather_layer = WeatherLayer(root)
        self.weather_layer.setGeometry(root.rect())
        self.weather_layer.set_theme(self.palette.mode, self.palette.accent)
        self.weather_layer.set_mode(saved_weather)
        self._page_fade_anim = None
        self._fading_widget = None
        self.stack.currentChanged.connect(self._on_page_changed)
        self.weather_mode.currentIndexChanged.connect(self.change_weather_mode)

        self.nav.setCurrentRow(initial_page if initial_page is not None and 0 <= initial_page < len(NAV_ITEMS) else 0)
        self.select_mode('zapret')
        self.populate_apps([])

        # Window icon & system tray
        icon_path = platform_compat.assets_dir() / 'zhub.svg'
        self.setWindowIcon(QIcon(str(icon_path)) if icon_path.exists() else QIcon())
        self.tray = QSystemTrayIcon(self.windowIcon(), self)
        menu = QMenu(self)
        self.tray_open = menu.addAction(self.t('tray.open'), self.showNormal)
        self.tray_power = menu.addAction(self.t('tray.zapret_on'), self.toggle_zapret)
        self.tray_vpn = menu.addAction(self.t('tray.vpn_on'), self.tray_connect_vpn)
        self.tray_vpn.setToolTip(self.t('tray.vpn_tip'))
        self.tray_check = menu.addAction(self.t('tray.check'), lambda: self.call('check'))
        self.tray_retry = menu.addAction(self.t('tray.retry'), lambda: self.call('check_failed'))
        self.tray_scan = menu.addAction(self.t('tray.scan'), lambda: self.call('failover', force=True))
        self.tray_undo = menu.addAction(self.t('tray.undo'), lambda: self.call('undo_strategy'))
        self.tray_diagnose = menu.addAction(self.t('tray.diagnose'), self.check_installation)
        menu.addSeparator()
        self.tray_quit = menu.addAction(self.t('tray.quit'), self.quit_ui)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda _: self.showNormal())
        self.tray.setToolTip('zhub')
        self.tray.show()

        # Apply live theme & icons, seed local preview config
        self._load_local_zapret_config()
        self.apply_theme()
        self.retranslate_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(5000)
        self.refresh()

    # ------------------------------------------------------------------
    # Localization & Styling helpers
    # ------------------------------------------------------------------

    def t(self, key: str, **kwargs) -> str:
        return i18n.tr(key, self.lang, **kwargs)

    def _format_interval(self, minutes: int) -> str:
        if minutes >= 60 and minutes % 60 == 0:
            return self.t('interval.hours_short', n=minutes // 60)
        return self.t('interval.minutes_short', n=minutes)

    def _divider(self) -> QFrame:
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        line.setFixedHeight(1)
        line.setStyleSheet(f'background: {self.palette.border}; border: 0;')
        self._dividers.append(line)
        return line

    def _on_page_changed(self, index: int):
        if hasattr(self, 'weather_layer'):
            self.weather_layer.refresh_surfaces()
        self._update_nav_icons()
        if index == 6 and not self._zapret_loaded:
            self.load_zapret_config()
        if index == 7:
            self._update_runtime_info(allow_local_probe=True)

    def _update_nav_icons(self):
        current = self.nav.currentRow()
        for row, (_key, icon_name) in enumerate(NAV_ITEMS):
            item = self.nav.item(row)
            if item is None:
                continue
            color = self.palette.accent if row == current else self.palette.text_muted
            item.setIcon(icons.render_icon(icon_name, color, 16))

    def _update_icons(self):
        sec = self.palette.text_secondary
        on_acc = self.palette.accent_on
        self._update_nav_icons()
        self.diagnose_button.setIcon(icons.render_icon('wrench', sec, 16))
        self.undo_button.setIcon(icons.render_icon('undo', sec, 16))
        self.network_button.setIcon(icons.render_icon('dns', sec, 16))
        self.mode_buttons['zapret'].setIcon(icons.render_icon('shield', sec, 16))
        self.mode_buttons['vpn'].setIcon(icons.render_icon('vpn', sec, 16))
        self.check_button.setIcon(icons.render_icon('refresh', on_acc, 16))
        self.quick_scan_button.setIcon(icons.render_icon('play', sec, 16))
        self.scan_button.setIcon(icons.render_icon('sliders', sec, 16))
        self.copy_diag_button.setIcon(icons.render_icon('copy', sec, 16))
        self.zapret_refresh_btn.setIcon(icons.render_icon('refresh', sec, 16))
        self.zapret_save_strategy_btn.setIcon(icons.render_icon('plus', sec, 16))
        self.zapret_apply_btn.setIcon(icons.render_icon('save', on_acc, 16))
        self.zapret_copy_linux_btn.setIcon(icons.render_icon('copy', sec, 16))
        self.zapret_copy_win_btn.setIcon(icons.render_icon('copy', sec, 16))
        self.accent_refresh_btn.setIcon(icons.render_icon('refresh', sec, 16))
        self.accent_pick_btn.setIcon(icons.render_icon('palette', sec, 16))
        self.save_monitor_button.setIcon(icons.render_icon('save', on_acc, 16))
        self.export_backup_button.setIcon(icons.render_icon('download', sec, 16))
        self.import_backup_button.setIcon(icons.render_icon('upload', sec, 16))

    def apply_theme(self):
        self.palette = theme.build_palette(
            mode=self.theme_mode_pref,
            accent_source=self.accent_source_pref,
            custom_accent=self.custom_accent_pref,
            detected=self.detected_theme,
        )
        p = self.palette
        polish_qss = (
            f"\nQTableWidget::item {{ border: 0; border-bottom: 1px solid {p.border}; }}"
            f"\nQTableWidget::item:focus {{ outline: 0; }}"
            f"\nQSpinBox::up-button, QSpinBox::down-button {{ background: transparent; border: 0; width: 16px; }}"
            f"\nQScrollArea > QWidget > QWidget {{ background: transparent; }}"
        )
        qss = theme.build_stylesheet(self.palette) + polish_qss
        if self.styleSheet() != qss:
            self.setStyleSheet(qss)

        for div in self._dividers:
            div.setStyleSheet(f'background: {self.palette.border}; border: 0;')
        if hasattr(self, '_root_canvas'):
            self._root_canvas.set_palette(self.palette)
        if hasattr(self, 'weather_layer'):
            self.weather_layer.set_theme(self.palette.mode, self.palette.accent)
        self.brand_mark.set_palette(self.palette)
        self.power.set_palette(self.palette)
        self._update_status_dot()
        self._update_icons()
        self._refresh_accent_ui()

    def _update_status_dot(self):
        if not self.state.get('installed'):
            color = self.palette.text_muted
        elif self.state.get('mode') == 'vpn' or self.state.get('zapret_active'):
            color = self.palette.ok
        else:
            color = self.palette.warn
        self.status_dot.set_color(color)

    def _refresh_accent_ui(self):
        if not hasattr(self, 'accent_detected_label'):
            return
        det = self.detected_theme
        self.accent_detected_label.setText(
            f"{self.t('settings.accent_detected', source=det.source_label)} · {det.accent.upper()}"
        )
        self.accent_preview_dot.set_color(self.palette.accent)
        active_hex = self.palette.accent.lower()
        for btn, _name, hex_val in self._accent_swatch_buttons:
            is_selected = (self.accent_source_pref == 'custom' and active_hex == hex_val.lower())
            border = f'2px solid {self.palette.text_primary}' if is_selected else f'1px solid {self.palette.border_strong}'
            btn.setStyleSheet(
                f'QPushButton {{ background: {hex_val}; border: {border}; border-radius: 6px; padding: 0; }}'
                f'QPushButton:hover {{ border: 2px solid {self.palette.text_primary}; }}'
            )
        if hasattr(self, 'runtime_accent_val'):
            self.runtime_accent_val.setText(f'{self.palette.source_label} · {self.palette.accent.upper()}')

    def retranslate_ui(self):
        for title_lbl, sub_lbl, title_key, sub_key in self._page_headers:
            title_lbl.setText(self.t(title_key))
            sub_lbl.setText(self.t(sub_key))

        self.brand_label.setText(self.t('app.brand'))
        self.tagline_label.setText(self.t('app.tagline'))
        for idx, (key, _icon) in enumerate(NAV_ITEMS):
            item = self.nav.item(idx)
            if item is not None:
                item.setText(self.t(key))
        self.detailed_mode.setText(self.t('app.detailed_mode'))
        self.detailed_mode.setAccessibleName(self.t('app.detailed_mode_a11y'))
        self.save_prefs_button.setText(self.t('app.save_prefs'))
        self.save_prefs_button.setToolTip(self.t('app.save_prefs_tip'))

        # Home
        self.diagnose_button.setText(self.t('home.action.diagnose'))
        self.undo_button.setText(self.t('home.action.undo'))
        self.network_button.setText(self.t('home.action.network'))
        self.mode_buttons['zapret'].setText(self.t('home.mode.zapret'))
        self.mode_buttons['vpn'].setText(self.t('home.mode.vpn'))
        self.power.set_labels(
            self.t('home.power.connect'),
            self.t('home.power.disconnect'),
            self.t('home.power.a11y_on'),
            self.t('home.power.a11y_off'),
        )
        self.vpn_server_label.setText(self.t('home.vpn_server'))
        self.add_server_home_button.setText(self.t('home.vpn_add_server'))
        self.home_vpn_win_note.setText(self.t('vpn.windows_unsupported'))
        self.rail_title.setText(self.t('home.rail.title'))
        self.check_button.setText(self.t('home.rail.check_now'))
        self.quick_scan_button.setText(self.t('home.rail.quick_scan'))
        self.scan_button.setText(self.t('home.rail.full_scan'))
        self.cancel_button.setText(self.t('home.rail.cancel_scan'))
        self.current_strategy_heading.setText(self.t('home.rail.current_strategy'))
        self.favorites_title.setText(self.t('home.rail.favorites_title'))
        self.favorite_services_list.setAccessibleName(self.t('home.rail.favorites_a11y'))
        self.favorite_service_check_button.setText(self.t('home.rail.check_service'))

        # Services
        self.auto.setText(self.t('services.auto_check'))
        self.auto.setAccessibleName(self.t('services.auto_check_a11y'))
        self.interval_label.setText(self.t('interval.label'))
        self.interval_preset.blockSignals(True)
        for idx, (_mins, key) in enumerate(INTERVAL_PRESETS):
            self.interval_preset.setItemText(idx, self.t(key))
        self.interval_preset.blockSignals(False)
        self.interval_minutes.setSuffix(self.t('interval.custom_suffix'))
        self.auto_strategy.setText(self.t('services.auto_strategy'))
        self.auto_strategy.setAccessibleName(self.t('services.auto_strategy_a11y'))
        self.notify_failures.setText(self.t('services.notifications'))
        self.auto_note.setText(self.t('services.auto_note'))
        self.services_search.setPlaceholderText(self.t('services.search'))
        self.services_search.setAccessibleName(self.t('services.search_a11y'))
        self.service_filter.blockSignals(True)
        self.service_filter.setItemText(0, self.t('services.filter_all'))
        self.service_filter.setItemText(1, self.t('services.filter_failed'))
        self.service_filter.setItemText(2, self.t('services.filter_untested'))
        self.service_filter.blockSignals(False)
        self.services.setHorizontalHeaderLabels([
            self.t('services.col.check'),
            self.t('services.col.favorite'),
            self.t('services.col.service'),
            self.t('services.col.endpoints'),
            self.t('services.col.result'),
        ])
        self.retry_failed_button.setText(self.t('services.retry_failed'))
        self.save_monitor_button.setText(self.t('services.save'))

        # Strategies
        self.strategy_search.setPlaceholderText(self.t('strategies.search'))
        self.strategy_search.setAccessibleName(self.t('strategies.search_a11y'))
        self.favorite_filter.blockSignals(True)
        self.favorite_filter.setItemText(0, self.t('strategies.filter_all'))
        self.favorite_filter.setItemText(1, self.t('strategies.filter_fav'))
        self.favorite_filter.blockSignals(False)
        self.presets.setHorizontalHeaderLabels([
            self.t('strategies.col.name'),
            self.t('strategies.col.available'),
            self.t('strategies.col.median'),
            self.t('strategies.col.result'),
        ])
        self.check_selected_strategy_btn.setText(self.t('strategies.check_selected'))
        self.quick_scan_strategy_btn.setText(self.t('strategies.quick_scan'))
        self.check_all_strategies_btn.setText(self.t('strategies.check_all'))
        self.delete_custom_strategy_btn.setText(self.t('strategies.delete_custom'))

        # VPN
        self.vpn_platform_note.setText(self.t('vpn.windows_unsupported'))
        self.link.setPlaceholderText(self.t('vpn.link_placeholder'))
        self.add_vpn_button.setText(self.t('vpn.add'))
        self.vpns.setHorizontalHeaderLabels([
            self.t('vpn.col.server'),
            self.t('vpn.col.protocol'),
            self.t('vpn.col.state'),
            self.t('vpn.col.ping'),
        ])
        self.ping_note.setText(self.t('vpn.ping.note'))
        self.connect_vpn_button.setText(self.t('vpn.connect'))
        self.ping_vpn_button.setText(self.t('vpn.ping_selected'))
        self.delete_vpn_button.setText(self.t('vpn.delete'))
        self.export_backup_button.setText(self.t('vpn.export_backup'))
        self.import_backup_button.setText(self.t('vpn.import_backup'))

        # Apps
        self.default_route_label.setText(self.t('apps.default_label'))
        self.default_route.blockSignals(True)
        self.default_route.setItemText(0, self.t('apps.route.vpn'))
        self.default_route.setItemText(1, self.t('apps.route.direct'))
        self.default_route.blockSignals(False)
        self.search.setPlaceholderText(self.t('apps.search'))
        self.apps_table.setHorizontalHeaderLabels([self.t('apps.col.app'), self.t('apps.col.route')])
        self.apps_note.setText(self.t('apps.note'))
        self.reload_apps_button.setText(self.t('apps.reload'))
        self.save_rules_button.setText(self.t('apps.save'))

        # History
        self.history.setHorizontalHeaderLabels([
            self.t('history.col.time'),
            self.t('history.col.event'),
            self.t('history.col.before'),
            self.t('history.col.after'),
        ])
        self.copy_diag_button.setText(self.t('history.copy_diag'))

        # Configurator
        self._retranslate_zapret_config()

        # Settings
        self._retranslate_settings()

        # Tray
        self.tray_open.setText(self.t('tray.open'))
        self.tray_vpn.setToolTip(self.t('tray.vpn_tip'))
        self.tray_check.setText(self.t('tray.check'))
        self.tray_retry.setText(self.t('tray.retry'))
        self.tray_scan.setText(self.t('tray.scan'))
        self.tray_undo.setText(self.t('tray.undo'))
        self.tray_diagnose.setText(self.t('tray.diagnose'))
        self.tray_quit.setText(self.t('tray.quit'))

        # Re-render dynamic data in new language
        if self.state:
            self.render(self.state)
        else:
            self.update_controls()
            self.update_favorite_services()

    # ------------------------------------------------------------------
    # Page 6: Zapret Configurator
    # ------------------------------------------------------------------

    def _build_zapret_config_page(self):
        page = self.page('config.title', 'config.subtitle')

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        self.zapret_template_label = QLabel(self.t('config.template.label'))
        self.zapret_template_label.setObjectName('subtitle')
        hdr.addWidget(self.zapret_template_label)
        self.zapret_template_combo = QComboBox()
        self.zapret_template_combo.setMinimumWidth(200)
        self.zapret_template_combo.addItem(self.t('config.template.live'), None)
        hdr.addWidget(self.zapret_template_combo)
        self.zapret_load_btn = self.button(hdr, self.t('config.template.load'), self.load_selected_zapret_template)
        self.zapret_refresh_btn = self.button(hdr, self.t('config.action.reload'), lambda: self.load_zapret_config(None))
        hdr.addStretch()
        self.zapret_save_strategy_btn = self.button(hdr, self.t('config.action.save_strategy'), self.save_zapret_as_strategy)
        self.zapret_apply_btn = self.button(hdr, self.t('config.action.save_apply'), self.save_zapret_config, True)
        page.addLayout(hdr)

        self.zapret_status_note = QLabel()
        self.zapret_status_note.setObjectName('note')
        self.zapret_status_note.setWordWrap(True)
        self.zapret_status_note.setVisible(False)
        page.addWidget(self.zapret_status_note)

        self.zapret_tabs = QTabWidget()
        self.zapret_tabs.setProperty('weatherSurface', True)
        self.zapret_tabs.setProperty('weatherRadius', 12)
        self.zapret_tabs.setProperty('weatherKey', 'zapret-tabs')
        self.zapret_tabs.currentChanged.connect(lambda _i: self.weather_layer.refresh_surfaces() if hasattr(self, 'weather_layer') else None)
        page.addWidget(self.zapret_tabs, 1)

        # Sub-tab 0: Rules
        rules_tab = QWidget()
        rl = QVBoxLayout(rules_tab)
        rl.setContentsMargins(12, 12, 12, 12)
        rl.setSpacing(12)

        rule_btns = QHBoxLayout()
        rule_btns.setSpacing(8)
        self.rule_add_btn = self.button(rule_btns, self.t('config.rule.add'), self.add_zapret_rule)
        self.rule_dup_btn = self.button(rule_btns, self.t('config.rule.duplicate'), self.duplicate_zapret_rule)
        self.rule_up_btn = self.button(rule_btns, self.t('config.rule.up'), lambda: self.move_zapret_rule(-1))
        self.rule_down_btn = self.button(rule_btns, self.t('config.rule.down'), lambda: self.move_zapret_rule(1))
        rule_btns.addStretch()
        self.rule_del_btn = self.button(rule_btns, self.t('config.rule.delete'), self.delete_zapret_rule)
        self.rule_del_btn.setObjectName('danger')
        rl.addLayout(rule_btns)

        self.zapret_rules_table = self.table([
            self.t('config.col.enabled'),
            self.t('config.col.protocol'),
            self.t('config.col.ports'),
            self.t('config.col.hostlist'),
            self.t('config.col.desync'),
            self.t('config.col.fooling'),
            self.t('config.col.repeats'),
        ])
        self.zapret_rules_table.verticalHeader().setDefaultSectionSize(38)
        self.zapret_rules_table.setMinimumHeight(140)
        self.zapret_rules_table.setMaximumHeight(220)
        rh = self.zapret_rules_table.horizontalHeader()
        rh.setSectionResizeMode(0, QHeaderView.Fixed)
        rh.setSectionResizeMode(1, QHeaderView.Fixed)
        rh.setSectionResizeMode(6, QHeaderView.Fixed)
        self.zapret_rules_table.setColumnWidth(0, 56)
        self.zapret_rules_table.setColumnWidth(1, 76)
        self.zapret_rules_table.setColumnWidth(6, 64)
        self.zapret_rules_table.itemSelectionChanged.connect(self._on_zapret_rule_selected)
        self.zapret_rules_table.itemChanged.connect(self._on_zapret_rule_item_changed)
        rl.addWidget(self.zapret_rules_table)

        editor_scroll = QScrollArea()
        editor_scroll.setWidgetResizable(True)
        editor_scroll.setFrameShape(QFrame.NoFrame)
        editor_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        editor_card = QFrame()
        editor_card.setObjectName('card')
        ec_layout = QVBoxLayout(editor_card)
        ec_layout.setContentsMargins(16, 12, 16, 12)
        ec_layout.setSpacing(8)
        self.rule_editor_title = QLabel(self.t('config.rule.editor_title'))
        self.rule_editor_title.setObjectName('railTitle')
        ec_layout.addWidget(self.rule_editor_title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)
        self._rule_labels: dict[str, QLabel] = {}

        def add_field(row_i: int, col_pair: int, key: str, widget: QWidget):
            lbl = QLabel(self.t(key))
            lbl.setObjectName('subtitle')
            self._rule_labels[key] = lbl
            grid.addWidget(lbl, row_i, col_pair * 2)
            grid.addWidget(widget, row_i, col_pair * 2 + 1)

        self.ed_protocol = QComboBox()
        self.ed_protocol.addItems(list(zapret_config.VALID_PROTOCOLS))
        self.ed_ports = QLineEdit()
        self.ed_ports.setPlaceholderText('80,443')
        self.ed_filter_l7 = QLineEdit()
        self.ed_filter_l7.setPlaceholderText('quic, discord, stun')

        self.ed_hostlist_mode = QComboBox()
        self.ed_hostlist_mode.addItems(list(zapret_config.VALID_HOSTLIST_MODES))
        self.ed_hostlist_domains = QLineEdit()
        self.ed_hostlist_domains.setPlaceholderText('youtube.com,googlevideo.com')
        self.ed_hostlist_file = QLineEdit()
        self.ed_hostlist_exclude = QLineEdit()
        self.ed_ipset_file = QLineEdit()

        self.ed_desync = QComboBox()
        self.ed_desync.setEditable(True)
        self.ed_desync.addItems(list(_DESYNC_PRESETS))
        self.ed_split_pos = QLineEdit()
        self.ed_split_pos.setPlaceholderText('2,sniext+1')
        self.ed_split_seqovl = QSpinBox()
        self.ed_split_seqovl.setRange(0, 65535)
        self.ed_split_seqovl.setSpecialValueText('—')
        self.ed_split_seqovl_pattern = self._bin_combo()

        self.ed_fooling = QComboBox()
        self.ed_fooling.setEditable(True)
        self.ed_fooling.addItems(list(_FOOLING_PRESETS))
        self.ed_repeats = QSpinBox()
        self.ed_repeats.setRange(0, 20)
        self.ed_repeats.setSpecialValueText('—')
        self.ed_ttl = QSpinBox()
        self.ed_ttl.setRange(0, 255)
        self.ed_ttl.setSpecialValueText('—')
        self.ed_autottl = QLineEdit()
        self.ed_autottl.setPlaceholderText('2 or 1:3-20')

        self.ed_fake_tls = self._bin_combo()
        self.ed_fake_quic = self._bin_combo()
        self.ed_fake_unknown_udp = self._bin_combo()
        self.ed_fake_discord = self._bin_combo()
        self.ed_fake_stun = self._bin_combo()
        self.ed_ip_id = QComboBox()
        self.ed_ip_id.addItems(list(zapret_config.VALID_IP_ID))
        self.ed_cutoff = QLineEdit()
        self.ed_cutoff.setPlaceholderText('n2 / d3')
        self.ed_any_protocol = QCheckBox(self.t('config.rule.any_protocol'))

        add_field(0, 0, 'config.rule.protocol', self.ed_protocol)
        add_field(0, 1, 'config.rule.ports', self.ed_ports)
        add_field(1, 0, 'config.rule.filter_l7', self.ed_filter_l7)
        add_field(1, 1, 'config.rule.hostlist_mode', self.ed_hostlist_mode)
        add_field(2, 0, 'config.rule.hostlist_domains', self.ed_hostlist_domains)
        add_field(2, 1, 'config.rule.hostlist_file', self.ed_hostlist_file)
        add_field(3, 0, 'config.rule.hostlist_exclude', self.ed_hostlist_exclude)
        add_field(3, 1, 'config.rule.ipset_file', self.ed_ipset_file)
        add_field(4, 0, 'config.rule.desync', self.ed_desync)
        add_field(4, 1, 'config.rule.split_pos', self.ed_split_pos)
        add_field(5, 0, 'config.rule.split_seqovl', self.ed_split_seqovl)
        add_field(5, 1, 'config.rule.split_seqovl_pattern', self.ed_split_seqovl_pattern)
        add_field(6, 0, 'config.rule.fooling', self.ed_fooling)
        add_field(6, 1, 'config.rule.repeats', self.ed_repeats)
        add_field(7, 0, 'config.rule.ttl', self.ed_ttl)
        add_field(7, 1, 'config.rule.autottl', self.ed_autottl)
        add_field(8, 0, 'config.rule.fake_tls', self.ed_fake_tls)
        add_field(8, 1, 'config.rule.fake_quic', self.ed_fake_quic)
        add_field(9, 0, 'config.rule.fake_unknown_udp', self.ed_fake_unknown_udp)
        add_field(9, 1, 'config.rule.fake_discord', self.ed_fake_discord)
        add_field(10, 0, 'config.rule.fake_stun', self.ed_fake_stun)
        add_field(10, 1, 'config.rule.ip_id', self.ed_ip_id)
        add_field(11, 0, 'config.rule.cutoff', self.ed_cutoff)
        grid.addWidget(self.ed_any_protocol, 11, 2, 1, 2)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

        ec_layout.addLayout(grid)
        editor_scroll.setWidget(editor_card)
        rl.addWidget(editor_scroll, 1)
        self.rule_editor_card = editor_card

        # Connect all rule editor controls
        for combo in (self.ed_protocol, self.ed_hostlist_mode, self.ed_ip_id):
            combo.currentIndexChanged.connect(self._apply_rule_editor)
        for combo in (
            self.ed_desync, self.ed_fooling, self.ed_split_seqovl_pattern,
            self.ed_fake_tls, self.ed_fake_quic, self.ed_fake_unknown_udp,
            self.ed_fake_discord, self.ed_fake_stun,
        ):
            combo.currentTextChanged.connect(self._apply_rule_editor)
        for edit in (
            self.ed_ports, self.ed_filter_l7, self.ed_hostlist_domains,
            self.ed_hostlist_file, self.ed_hostlist_exclude, self.ed_ipset_file,
            self.ed_split_pos, self.ed_autottl, self.ed_cutoff,
        ):
            edit.textChanged.connect(self._apply_rule_editor)
        for spin in (self.ed_split_seqovl, self.ed_repeats, self.ed_ttl):
            spin.valueChanged.connect(self._apply_rule_editor)
        self.ed_any_protocol.toggled.connect(self._apply_rule_editor)

        self.zapret_tabs.addTab(rules_tab, self.t('config.tab.rules'))

        # Sub-tab 1: General & Ports
        global_tab = QWidget()
        gl_wrap = QVBoxLayout(global_tab)
        gl_wrap.setContentsMargins(12, 12, 12, 12)
        gl_card = QFrame()
        gl_card.setObjectName('card')
        gl = QGridLayout(gl_card)
        gl.setContentsMargins(16, 16, 16, 16)
        gl.setHorizontalSpacing(16)
        gl.setVerticalSpacing(12)
        self._global_labels: dict[str, QLabel] = {}

        def add_gfield(row_i: int, col_pair: int, key: str, widget: QWidget):
            lbl = QLabel(self.t(key))
            lbl.setObjectName('subtitle')
            self._global_labels[key] = lbl
            gl.addWidget(lbl, row_i, col_pair * 2)
            gl.addWidget(widget, row_i, col_pair * 2 + 1)

        self.gl_fwtype = QComboBox()
        self.gl_fwtype.addItems(list(zapret_config.VALID_FWTYPE))
        self.gl_mode_filter = QComboBox()
        self.gl_mode_filter.addItems(list(zapret_config.VALID_MODE_FILTER))
        self.gl_disable_ipv6 = QCheckBox(self.t('config.global.disable_ipv6'))
        self.gl_nfqws_enable = QCheckBox(self.t('config.global.nfqws_enable'))
        self.gl_tcp_ports = QLineEdit()
        self.gl_udp_ports = QLineEdit()
        self.gl_tcp_pkt_out = QSpinBox()
        self.gl_tcp_pkt_out.setRange(0, 1000)
        self.gl_tcp_pkt_in = QSpinBox()
        self.gl_tcp_pkt_in.setRange(0, 1000)
        self.gl_udp_pkt_out = QSpinBox()
        self.gl_udp_pkt_out.setRange(0, 1000)
        self.gl_udp_pkt_in = QSpinBox()
        self.gl_udp_pkt_in.setRange(0, 1000)
        self.gl_retrans = QSpinBox()
        self.gl_retrans.setRange(1, 100)
        self.gl_fail_thr = QSpinBox()
        self.gl_fail_thr.setRange(1, 100)
        self.gl_fail_time = QSpinBox()
        self.gl_fail_time.setRange(1, 86400)

        add_gfield(0, 0, 'config.global.fwtype', self.gl_fwtype)
        add_gfield(0, 1, 'config.global.mode_filter', self.gl_mode_filter)
        gl.addWidget(self.gl_disable_ipv6, 1, 0, 1, 2)
        gl.addWidget(self.gl_nfqws_enable, 1, 2, 1, 2)
        add_gfield(2, 0, 'config.global.tcp_ports', self.gl_tcp_ports)
        add_gfield(2, 1, 'config.global.udp_ports', self.gl_udp_ports)
        add_gfield(3, 0, 'config.global.tcp_pkt_out', self.gl_tcp_pkt_out)
        add_gfield(3, 1, 'config.global.tcp_pkt_in', self.gl_tcp_pkt_in)
        add_gfield(4, 0, 'config.global.udp_pkt_out', self.gl_udp_pkt_out)
        add_gfield(4, 1, 'config.global.udp_pkt_in', self.gl_udp_pkt_in)
        add_gfield(5, 0, 'config.global.auto_retrans', self.gl_retrans)
        add_gfield(5, 1, 'config.global.auto_fail', self.gl_fail_thr)
        add_gfield(6, 0, 'config.global.auto_fail_time', self.gl_fail_time)
        gl.setColumnStretch(1, 1)
        gl.setColumnStretch(3, 1)
        gl_wrap.addWidget(gl_card)
        gl_wrap.addStretch()

        for combo in (self.gl_fwtype, self.gl_mode_filter):
            combo.currentIndexChanged.connect(self._apply_global_editor)
        for chk in (self.gl_disable_ipv6, self.gl_nfqws_enable):
            chk.toggled.connect(self._apply_global_editor)
        for edit in (self.gl_tcp_ports, self.gl_udp_ports):
            edit.textChanged.connect(self._apply_global_editor)
        for spin in (
            self.gl_tcp_pkt_out, self.gl_tcp_pkt_in, self.gl_udp_pkt_out,
            self.gl_udp_pkt_in, self.gl_retrans, self.gl_fail_thr, self.gl_fail_time,
        ):
            spin.valueChanged.connect(self._apply_global_editor)

        self.zapret_tabs.addTab(global_tab, self.t('config.tab.global'))

        # Sub-tab 2: Domains & Exclusions
        dom_tab = QWidget()
        dl = QHBoxLayout(dom_tab)
        dl.setContentsMargins(12, 12, 12, 12)
        dl.setSpacing(16)

        left_dom = QVBoxLayout()
        left_dom.setSpacing(8)
        lh = QHBoxLayout()
        self.custom_domains_label = QLabel(self.t('config.domains.custom'))
        self.custom_domains_label.setObjectName('railTitle')
        lh.addWidget(self.custom_domains_label)
        lh.addStretch()
        self.custom_domains_count = QLabel()
        self.custom_domains_count.setObjectName('subtitle')
        lh.addWidget(self.custom_domains_count)
        left_dom.addLayout(lh)
        self.zapret_custom_domains = QPlainTextEdit()
        self.zapret_custom_domains.setObjectName('monoPreview')
        self.zapret_custom_domains.setPlaceholderText('example.com\nchat.openai.com')
        self.zapret_custom_domains.textChanged.connect(self._update_domain_counts)
        left_dom.addWidget(self.zapret_custom_domains, 1)
        dl.addLayout(left_dom, 1)

        right_dom = QVBoxLayout()
        right_dom.setSpacing(8)
        rh2 = QHBoxLayout()
        self.exclude_domains_label = QLabel(self.t('config.domains.exclude'))
        self.exclude_domains_label.setObjectName('railTitle')
        rh2.addWidget(self.exclude_domains_label)
        rh2.addStretch()
        self.exclude_domains_count = QLabel()
        self.exclude_domains_count.setObjectName('subtitle')
        rh2.addWidget(self.exclude_domains_count)
        right_dom.addLayout(rh2)
        self.zapret_exclude_domains = QPlainTextEdit()
        self.zapret_exclude_domains.setObjectName('monoPreview')
        self.zapret_exclude_domains.setPlaceholderText('gosuslugi.ru\nlocal.lan')
        self.zapret_exclude_domains.textChanged.connect(self._update_domain_counts)
        right_dom.addWidget(self.zapret_exclude_domains, 1)
        dl.addLayout(right_dom, 1)

        self.zapret_tabs.addTab(dom_tab, self.t('config.tab.domains'))

        # Sub-tab 3: Preview (Linux & Windows)
        prev_tab = QWidget()
        pl = QVBoxLayout(prev_tab)
        pl.setContentsMargins(12, 12, 12, 12)
        pl.setSpacing(12)

        lin_hdr = QHBoxLayout()
        self.preview_linux_label = QLabel(self.t('config.preview.linux'))
        self.preview_linux_label.setObjectName('railTitle')
        lin_hdr.addWidget(self.preview_linux_label)
        lin_hdr.addStretch()
        self.zapret_copy_linux_btn = self.button(lin_hdr, self.t('config.preview.copy'), lambda: self._copy_preview(self.zapret_linux_preview))
        pl.addLayout(lin_hdr)
        self.zapret_linux_preview = QPlainTextEdit()
        self.zapret_linux_preview.setObjectName('monoPreview')
        self.zapret_linux_preview.setReadOnly(True)
        pl.addWidget(self.zapret_linux_preview, 2)

        win_hdr = QHBoxLayout()
        self.preview_win_label = QLabel(self.t('config.preview.windows'))
        self.preview_win_label.setObjectName('railTitle')
        win_hdr.addWidget(self.preview_win_label)
        win_hdr.addStretch()
        self.zapret_copy_win_btn = self.button(win_hdr, self.t('config.preview.copy'), lambda: self._copy_preview(self.zapret_win_preview))
        pl.addLayout(win_hdr)
        self.zapret_win_preview = QPlainTextEdit()
        self.zapret_win_preview.setObjectName('monoPreview')
        self.zapret_win_preview.setReadOnly(True)
        pl.addWidget(self.zapret_win_preview, 1)

        self.zapret_tabs.addTab(prev_tab, self.t('config.tab.preview'))

    def _bin_combo(self) -> QComboBox:
        cb = QComboBox()
        cb.setEditable(True)
        cb.addItem('')
        cb.addItems(self._zapret_fake_bins)
        return cb

    def _retranslate_zapret_config(self):
        self.zapret_template_label.setText(self.t('config.template.label'))
        if self.zapret_template_combo.count() > 0:
            self.zapret_template_combo.setItemText(0, self.t('config.template.live'))
        self.zapret_load_btn.setText(self.t('config.template.load'))
        self.zapret_refresh_btn.setText(self.t('config.action.reload'))
        self.zapret_save_strategy_btn.setText(self.t('config.action.save_strategy'))
        self.zapret_apply_btn.setText(self.t('config.action.save_apply'))
        self.zapret_tabs.setTabText(0, self.t('config.tab.rules'))
        self.zapret_tabs.setTabText(1, self.t('config.tab.global'))
        self.zapret_tabs.setTabText(2, self.t('config.tab.domains'))
        self.zapret_tabs.setTabText(3, self.t('config.tab.preview'))
        self.rule_add_btn.setText(self.t('config.rule.add'))
        self.rule_dup_btn.setText(self.t('config.rule.duplicate'))
        self.rule_up_btn.setText(self.t('config.rule.up'))
        self.rule_down_btn.setText(self.t('config.rule.down'))
        self.rule_del_btn.setText(self.t('config.rule.delete'))
        self.zapret_rules_table.setHorizontalHeaderLabels([
            self.t('config.col.enabled'),
            self.t('config.col.protocol'),
            self.t('config.col.ports'),
            self.t('config.col.hostlist'),
            self.t('config.col.desync'),
            self.t('config.col.fooling'),
            self.t('config.col.repeats'),
        ])
        self.rule_editor_title.setText(self.t('config.rule.editor_title'))
        for key, lbl in self._rule_labels.items():
            lbl.setText(self.t(key))
        self.ed_any_protocol.setText(self.t('config.rule.any_protocol'))
        for key, lbl in self._global_labels.items():
            lbl.setText(self.t(key))
        self.gl_disable_ipv6.setText(self.t('config.global.disable_ipv6'))
        self.gl_nfqws_enable.setText(self.t('config.global.nfqws_enable'))
        self.custom_domains_label.setText(self.t('config.domains.custom'))
        self.exclude_domains_label.setText(self.t('config.domains.exclude'))
        self.preview_linux_label.setText(self.t('config.preview.linux'))
        self.preview_win_label.setText(self.t('config.preview.windows'))
        self.zapret_copy_linux_btn.setText(self.t('config.preview.copy'))
        self.zapret_copy_win_btn.setText(self.t('config.preview.copy'))
        self._update_domain_counts()
        self._update_zapret_status_note()

    def _populate_zapret_templates(self):
        current = self.zapret_template_combo.currentData()
        self.zapret_template_combo.blockSignals(True)
        self.zapret_template_combo.clear()
        self.zapret_template_combo.addItem(self.t('config.template.live'), None)
        items = self.state.get('strategies') or strategies()
        for item in items:
            suffix = f" ({self.t('strategies.badge_custom')})" if item.get('custom') else ''
            self.zapret_template_combo.addItem(item['name'] + suffix, item['id'])
        idx = self.zapret_template_combo.findData(current)
        self.zapret_template_combo.setCurrentIndex(max(0, idx))
        self.zapret_template_combo.blockSignals(False)

    def _load_local_zapret_config(self, strategy_id: str | None = None):
        items = self.state.get('strategies') or strategies()
        target_path: Path | None = None
        if strategy_id:
            match = next((x for x in items if x['id'] == strategy_id), None)
            if match and match.get('path'):
                target_path = Path(match['path'])
        if target_path is None:
            bundled = platform_compat.assets_dir() / 'imported' / 'config'
            if bundled.is_file():
                target_path = bundled
        text = target_path.read_text(encoding='utf-8', errors='replace') if (target_path and target_path.is_file()) else ''
        cfg = zapret_config.parse_linux_config(text)
        self._apply_loaded_zapret_payload({
            'config': cfg.to_dict(),
            'custom_domains': list(self.state.get('custom_domains', [])),
            'exclude_domains': [],
            'fake_bins': zapret_config.list_fake_bins(),
        })
        self._populate_zapret_templates()

    def load_zapret_config(self, strategy_id: str | None = None):
        if self.state.get('api_version', 0) < 8:
            self._load_local_zapret_config(strategy_id)
            self._zapret_loaded = True
            self._update_zapret_status_note()
            return
        req = {'op': 'zapret_config_get'}
        if strategy_id:
            req['strategy_id'] = strategy_id

        def done(payload):
            self._zapret_loaded = True
            self._apply_loaded_zapret_payload(payload)
            self._update_zapret_status_note()

        def failed(_msg):
            self._load_local_zapret_config(strategy_id)
            self._zapret_loaded = True
            self._update_zapret_status_note()

        self.task(lambda: rpc(req), done, failed)

    def load_selected_zapret_template(self):
        strategy_id = self.zapret_template_combo.currentData()
        self.load_zapret_config(strategy_id)

    def _apply_loaded_zapret_payload(self, payload: dict):
        self._zapret_syncing = True
        try:
            self._zapret_cfg = zapret_config.ZapretConfig.from_dict(payload.get('config') or {})
            bins = payload.get('fake_bins') or zapret_config.list_fake_bins()
            self._zapret_fake_bins = list(bins)
            for combo in (
                self.ed_split_seqovl_pattern, self.ed_fake_tls, self.ed_fake_quic,
                self.ed_fake_unknown_udp, self.ed_fake_discord, self.ed_fake_stun,
            ):
                cur = combo.currentText()
                combo.clear()
                combo.addItem('')
                combo.addItems(self._zapret_fake_bins)
                combo.setCurrentText(cur)

            # Global controls
            cfg = self._zapret_cfg
            self.gl_fwtype.setCurrentText(cfg.fwtype)
            self.gl_mode_filter.setCurrentText(cfg.mode_filter)
            self.gl_disable_ipv6.setChecked(bool(cfg.disable_ipv6))
            self.gl_nfqws_enable.setChecked(bool(cfg.nfqws_enable))
            self.gl_tcp_ports.setText(cfg.nfqws_ports_tcp)
            self.gl_udp_ports.setText(cfg.nfqws_ports_udp)
            self.gl_tcp_pkt_out.setValue(int(cfg.nfqws_tcp_pkt_out))
            self.gl_tcp_pkt_in.setValue(int(cfg.nfqws_tcp_pkt_in))
            self.gl_udp_pkt_out.setValue(int(cfg.nfqws_udp_pkt_out))
            self.gl_udp_pkt_in.setValue(int(cfg.nfqws_udp_pkt_in))
            self.gl_retrans.setValue(int(cfg.autohostlist_retrans_threshold))
            self.gl_fail_thr.setValue(int(cfg.autohostlist_fail_threshold))
            self.gl_fail_time.setValue(int(cfg.autohostlist_fail_time))

            # Domains
            if 'custom_domains' in payload:
                self._zapret_custom_domains_list = list(payload.get('custom_domains') or [])
                self.zapret_custom_domains.setPlainText('\n'.join(self._zapret_custom_domains_list))
            if 'exclude_domains' in payload:
                self._zapret_exclude_domains_list = list(payload.get('exclude_domains') or [])
                self.zapret_exclude_domains.setPlainText('\n'.join(self._zapret_exclude_domains_list))
        finally:
            self._zapret_syncing = False

        self._refresh_zapret_rules_table(select_row=0 if self._zapret_cfg.rules else -1)
        self._update_domain_counts()
        self._refresh_zapret_previews()

    def _refresh_zapret_rules_table(self, select_row: int | None = None):
        self._zapret_syncing = True
        try:
            current = self.zapret_rules_table.currentRow() if select_row is None else select_row
            self.zapret_rules_table.setRowCount(len(self._zapret_cfg.rules))
            for idx, rule in enumerate(self._zapret_cfg.rules):
                chk = QTableWidgetItem()
                chk.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable)
                chk.setCheckState(Qt.Checked if rule.enabled else Qt.Unchecked)
                self.zapret_rules_table.setItem(idx, 0, chk)
                self.zapret_rules_table.setItem(idx, 1, QTableWidgetItem(rule.protocol.upper()))
                ports_l7 = rule.ports or rule.filter_l7 or '—'
                if rule.ports and rule.filter_l7:
                    ports_l7 = f'{rule.ports} ({rule.filter_l7})'
                self.zapret_rules_table.setItem(idx, 2, QTableWidgetItem(ports_l7))
                self.zapret_rules_table.setItem(idx, 3, QTableWidgetItem(rule.hostlist_mode))
                self.zapret_rules_table.setItem(idx, 4, QTableWidgetItem(rule.dpi_desync or '—'))
                self.zapret_rules_table.setItem(idx, 5, QTableWidgetItem(rule.fooling or '—'))
                self.zapret_rules_table.setItem(idx, 6, QTableWidgetItem(str(rule.repeats) if rule.repeats is not None else '—'))
            if 0 <= current < len(self._zapret_cfg.rules):
                self.zapret_rules_table.selectRow(current)
        finally:
            self._zapret_syncing = False
        self._on_zapret_rule_selected()

    def _on_zapret_rule_item_changed(self, item: QTableWidgetItem):
        if self._zapret_syncing or item.column() != 0:
            return
        row = item.row()
        if 0 <= row < len(self._zapret_cfg.rules):
            self._zapret_cfg.rules[row].enabled = (item.checkState() == Qt.Checked)
            self._refresh_zapret_previews()

    def _on_zapret_rule_selected(self):
        row = self.zapret_rules_table.currentRow()
        has_rule = 0 <= row < len(self._zapret_cfg.rules)
        self.rule_editor_card.setEnabled(has_rule)
        self.rule_dup_btn.setEnabled(has_rule)
        self.rule_del_btn.setEnabled(has_rule)
        self.rule_up_btn.setEnabled(has_rule and row > 0)
        self.rule_down_btn.setEnabled(has_rule and row < len(self._zapret_cfg.rules) - 1)
        if not has_rule:
            return
        rule = self._zapret_cfg.rules[row]
        self._zapret_syncing = True
        try:
            self.ed_protocol.setCurrentText(rule.protocol)
            self.ed_ports.setText(rule.ports)
            self.ed_filter_l7.setText(rule.filter_l7)
            self.ed_hostlist_mode.setCurrentText(rule.hostlist_mode)
            self.ed_hostlist_domains.setText(rule.hostlist_domains)
            self.ed_hostlist_file.setText(rule.hostlist_file)
            self.ed_hostlist_exclude.setText(rule.hostlist_exclude)
            self.ed_ipset_file.setText(rule.ipset_file)
            self.ed_desync.setCurrentText(rule.dpi_desync)
            self.ed_split_pos.setText(rule.split_pos)
            self.ed_split_seqovl.setValue(rule.split_seqovl or 0)
            self.ed_split_seqovl_pattern.setCurrentText(rule.split_seqovl_pattern)
            self.ed_fooling.setCurrentText(rule.fooling)
            self.ed_repeats.setValue(rule.repeats or 0)
            self.ed_ttl.setValue(rule.ttl or 0)
            self.ed_autottl.setText(rule.autottl)
            self.ed_fake_tls.setCurrentText(rule.fake_tls)
            self.ed_fake_quic.setCurrentText(rule.fake_quic)
            self.ed_fake_unknown_udp.setCurrentText(rule.fake_unknown_udp)
            self.ed_fake_discord.setCurrentText(rule.fake_discord)
            self.ed_fake_stun.setCurrentText(rule.fake_stun)
            self.ed_ip_id.setCurrentText(rule.ip_id)
            self.ed_cutoff.setText(rule.cutoff)
            self.ed_any_protocol.setChecked(bool(rule.any_protocol))
        finally:
            self._zapret_syncing = False

    def _apply_rule_editor(self, *_):
        if self._zapret_syncing:
            return
        row = self.zapret_rules_table.currentRow()
        if not (0 <= row < len(self._zapret_cfg.rules)):
            return
        rule = self._zapret_cfg.rules[row]
        rule.protocol = self.ed_protocol.currentText()
        rule.ports = self.ed_ports.text().strip()
        rule.filter_l7 = self.ed_filter_l7.text().strip()
        rule.hostlist_mode = self.ed_hostlist_mode.currentText()
        rule.hostlist_domains = self.ed_hostlist_domains.text().strip()
        rule.hostlist_file = self.ed_hostlist_file.text().strip()
        rule.hostlist_exclude = self.ed_hostlist_exclude.text().strip()
        rule.ipset_file = self.ed_ipset_file.text().strip()
        rule.dpi_desync = self.ed_desync.currentText().strip()
        rule.split_pos = self.ed_split_pos.text().strip()
        rule.split_seqovl = self.ed_split_seqovl.value() or None
        rule.split_seqovl_pattern = self.ed_split_seqovl_pattern.currentText().strip()
        rule.fooling = self.ed_fooling.currentText().strip()
        rule.repeats = self.ed_repeats.value() or None
        rule.ttl = self.ed_ttl.value() or None
        rule.autottl = self.ed_autottl.text().strip()
        rule.fake_tls = self.ed_fake_tls.currentText().strip()
        rule.fake_quic = self.ed_fake_quic.currentText().strip()
        rule.fake_unknown_udp = self.ed_fake_unknown_udp.currentText().strip()
        rule.fake_discord = self.ed_fake_discord.currentText().strip()
        rule.fake_stun = self.ed_fake_stun.currentText().strip()
        rule.ip_id = self.ed_ip_id.currentText()
        rule.cutoff = self.ed_cutoff.text().strip()
        rule.any_protocol = self.ed_any_protocol.isChecked()

        # Update table row in place
        self._zapret_syncing = True
        try:
            self.zapret_rules_table.item(row, 1).setText(rule.protocol.upper())
            ports_l7 = rule.ports or rule.filter_l7 or '—'
            if rule.ports and rule.filter_l7:
                ports_l7 = f'{rule.ports} ({rule.filter_l7})'
            self.zapret_rules_table.item(row, 2).setText(ports_l7)
            self.zapret_rules_table.item(row, 3).setText(rule.hostlist_mode)
            self.zapret_rules_table.item(row, 4).setText(rule.dpi_desync or '—')
            self.zapret_rules_table.item(row, 5).setText(rule.fooling or '—')
            self.zapret_rules_table.item(row, 6).setText(str(rule.repeats) if rule.repeats is not None else '—')
        finally:
            self._zapret_syncing = False
        self._refresh_zapret_previews()

    def _apply_global_editor(self, *_):
        if self._zapret_syncing:
            return
        cfg = self._zapret_cfg
        cfg.fwtype = self.gl_fwtype.currentText()
        cfg.mode_filter = self.gl_mode_filter.currentText()
        cfg.disable_ipv6 = self.gl_disable_ipv6.isChecked()
        cfg.nfqws_enable = self.gl_nfqws_enable.isChecked()
        cfg.nfqws_ports_tcp = self.gl_tcp_ports.text().strip()
        cfg.nfqws_ports_udp = self.gl_udp_ports.text().strip()
        cfg.nfqws_tcp_pkt_out = self.gl_tcp_pkt_out.value()
        cfg.nfqws_tcp_pkt_in = self.gl_tcp_pkt_in.value()
        cfg.nfqws_udp_pkt_out = self.gl_udp_pkt_out.value()
        cfg.nfqws_udp_pkt_in = self.gl_udp_pkt_in.value()
        cfg.autohostlist_retrans_threshold = self.gl_retrans.value()
        cfg.autohostlist_fail_threshold = self.gl_fail_thr.value()
        cfg.autohostlist_fail_time = self.gl_fail_time.value()
        self._refresh_zapret_previews()

    def add_zapret_rule(self):
        self._zapret_cfg.rules.append(zapret_config.ZapretRule())
        self._refresh_zapret_rules_table(select_row=len(self._zapret_cfg.rules) - 1)
        self._refresh_zapret_previews()

    def duplicate_zapret_rule(self):
        row = self.zapret_rules_table.currentRow()
        if not (0 <= row < len(self._zapret_cfg.rules)):
            return
        cloned = copy.deepcopy(self._zapret_cfg.rules[row])
        self._zapret_cfg.rules.insert(row + 1, cloned)
        self._refresh_zapret_rules_table(select_row=row + 1)
        self._refresh_zapret_previews()

    def move_zapret_rule(self, delta: int):
        row = self.zapret_rules_table.currentRow()
        target = row + delta
        if not (0 <= row < len(self._zapret_cfg.rules) and 0 <= target < len(self._zapret_cfg.rules)):
            return
        rules = self._zapret_cfg.rules
        rules[row], rules[target] = rules[target], rules[row]
        self._refresh_zapret_rules_table(select_row=target)
        self._refresh_zapret_previews()

    def delete_zapret_rule(self):
        row = self.zapret_rules_table.currentRow()
        if not (0 <= row < len(self._zapret_cfg.rules)):
            return
        self._zapret_cfg.rules.pop(row)
        next_row = min(row, len(self._zapret_cfg.rules) - 1)
        self._refresh_zapret_rules_table(select_row=next_row)
        self._refresh_zapret_previews()

    def _parse_domain_editor(self, editor: QPlainTextEdit) -> tuple[list[str], int]:
        valid: list[str] = []
        invalid = 0
        for raw in editor.toPlainText().splitlines():
            clean = raw.split('#', 1)[0].strip()
            if not clean:
                continue
            h = hostname(clean)
            if h:
                if h not in valid:
                    valid.append(h)
            else:
                invalid += 1
        return valid, invalid

    def _update_domain_counts(self):
        if not hasattr(self, 'custom_domains_count'):
            return
        c_valid, c_inv = self._parse_domain_editor(self.zapret_custom_domains)
        e_valid, e_inv = self._parse_domain_editor(self.zapret_exclude_domains)
        c_txt = self.t('config.domains.count', count=len(c_valid))
        if c_inv:
            c_txt += ' · ' + self.t('config.domains.invalid', count=c_inv)
        e_txt = self.t('config.domains.count', count=len(e_valid))
        if e_inv:
            e_txt += ' · ' + self.t('config.domains.invalid', count=e_inv)
        self.custom_domains_count.setText(c_txt)
        self.exclude_domains_count.setText(e_txt)

    def _refresh_zapret_previews(self):
        try:
            lin = zapret_config.render_linux_config(self._zapret_cfg)
            win = zapret_config.render_winws_command(self._zapret_cfg)
            self.zapret_linux_preview.setPlainText(lin)
            self.zapret_win_preview.setPlainText(win)
            self._update_zapret_status_note()
        except zapret_config.ConfigValidationError as exc:
            self.zapret_status_note.setObjectName('error')
            self.zapret_status_note.setText(str(exc))
            self.zapret_status_note.setVisible(True)
            self.zapret_status_note.style().unpolish(self.zapret_status_note)
            self.zapret_status_note.style().polish(self.zapret_status_note)

    def _update_zapret_status_note(self):
        if not hasattr(self, 'zapret_status_note'):
            return
        if self.state.get('api_version', 0) < 8:
            self.zapret_status_note.setObjectName('note')
            self.zapret_status_note.setText(self.t('config.offline_note'))
            self.zapret_status_note.setVisible(True)
            self.zapret_status_note.style().unpolish(self.zapret_status_note)
            self.zapret_status_note.style().polish(self.zapret_status_note)
        else:
            self.zapret_status_note.setVisible(False)

    def _copy_preview(self, editor: QPlainTextEdit):
        QApplication.clipboard().setText(editor.toPlainText())
        self.banner.setText(self.t('config.preview.copied'))

    def save_zapret_config(self):
        if self.state.get('api_version', 0) < 8:
            self.error(self.t('err.api8'))
            return
        try:
            zapret_config.validate_config(self._zapret_cfg)
        except zapret_config.ConfigValidationError as exc:
            self.error(str(exc))
            return
        custom_domains, c_inv = self._parse_domain_editor(self.zapret_custom_domains)
        exclude_domains, e_inv = self._parse_domain_editor(self.zapret_exclude_domains)
        if c_inv or e_inv:
            self.error(self.t('config.domains.invalid', count=c_inv + e_inv))
            return
        self.call(
            'zapret_config_save',
            config=self._zapret_cfg.to_dict(),
            custom_domains=custom_domains,
            exclude_domains=exclude_domains,
            apply=True,
        )

    def save_zapret_as_strategy(self):
        if self.state.get('api_version', 0) < 8:
            self.error(self.t('err.api8'))
            return
        try:
            zapret_config.validate_config(self._zapret_cfg)
        except zapret_config.ConfigValidationError as exc:
            self.error(str(exc))
            return
        name, ok = QInputDialog.getText(
            self,
            self.t('config.strategy_name_title'),
            self.t('config.strategy_name_prompt'),
        )
        if not ok or not name.strip():
            return
        try:
            slug = zapret_config.validate_strategy_slug(name)
        except zapret_config.ConfigValidationError as exc:
            self.error(str(exc))
            return
        self.call('zapret_strategy_save', name=slug, config=self._zapret_cfg.to_dict())

    def delete_custom_strategy(self):
        if self.state.get('api_version', 0) < 8:
            self.error(self.t('err.api8'))
            return
        try:
            sid = self.selected(self.presets)
        except ValueError as exc:
            self.error(str(exc))
            return
        if not isinstance(sid, str) or not sid.startswith('custom-'):
            return
        row = self.presets.currentRow()
        display = self.presets.item(row, 0).text() if row >= 0 else sid
        ans = QMessageBox.question(
            self,
            self.t('strategies.delete_confirm_title'),
            self.t('strategies.delete_confirm_body', name=display),
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans == QMessageBox.Yes:
            self.call('zapret_strategy_delete', id=sid)

    # ------------------------------------------------------------------
    # Page 7: Settings
    # ------------------------------------------------------------------

    def _build_settings_page(self):
        page = self.page('settings.title', 'settings.subtitle')
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        container = QWidget()
        cl = QVBoxLayout(container)
        cl.setContentsMargins(0, 0, 4, 0)
        cl.setSpacing(16)

        # Card 1: Appearance & System Accent
        app_card = QFrame()
        app_card.setObjectName('card')
        app_card.setProperty('weatherSurface', True)
        app_card.setProperty('weatherRadius', 12)
        app_card.setProperty('weatherKey', 'settings-appearance')
        ac = QVBoxLayout(app_card)
        ac.setContentsMargins(20, 16, 20, 16)
        ac.setSpacing(12)
        self.settings_appearance_title = QLabel(self.t('settings.section.appearance'))
        self.settings_appearance_title.setObjectName('railTitle')
        ac.addWidget(self.settings_appearance_title)

        ag = QGridLayout()
        ag.setHorizontalSpacing(16)
        ag.setVerticalSpacing(12)

        self.settings_lang_label = QLabel(self.t('settings.language'))
        self.settings_lang_label.setObjectName('subtitle')
        self.language_combo = QComboBox()
        self.language_combo.setMinimumWidth(200)
        self.language_combo.setMaximumWidth(280)
        self.language_combo.addItem(self.t('settings.language_auto'), 'auto')
        for code in i18n.SUPPORTED_LANGUAGES:
            self.language_combo.addItem(i18n.LANGUAGE_META[code]['native'], code)
        self.language_combo.setCurrentIndex(max(0, self.language_combo.findData(self.lang_pref)))
        self.language_combo.currentIndexChanged.connect(self._on_language_changed)
        ag.addWidget(self.settings_lang_label, 0, 0)
        ag.addWidget(self.language_combo, 0, 1, Qt.AlignLeft)

        self.settings_theme_label = QLabel(self.t('settings.theme_mode'))
        self.settings_theme_label.setObjectName('subtitle')
        self.theme_mode_combo = QComboBox()
        self.theme_mode_combo.setMinimumWidth(200)
        self.theme_mode_combo.setMaximumWidth(280)
        for val, key in (('auto', 'settings.theme_auto'), ('dark', 'settings.theme_dark'), ('light', 'settings.theme_light')):
            self.theme_mode_combo.addItem(self.t(key), val)
        self.theme_mode_combo.setCurrentIndex(max(0, self.theme_mode_combo.findData(self.theme_mode_pref)))
        self.theme_mode_combo.currentIndexChanged.connect(self._on_theme_mode_changed)
        ag.addWidget(self.settings_theme_label, 1, 0)
        ag.addWidget(self.theme_mode_combo, 1, 1, Qt.AlignLeft)

        self.settings_accent_label = QLabel(self.t('settings.accent_source'))
        self.settings_accent_label.setObjectName('subtitle')
        accent_src_row = QHBoxLayout()
        accent_src_row.setSpacing(8)
        self.accent_source_combo = QComboBox()
        self.accent_source_combo.addItem(self.t('settings.accent_auto'), 'auto')
        self.accent_source_combo.addItem(self.t('settings.accent_custom'), 'custom')
        self.accent_source_combo.setCurrentIndex(max(0, self.accent_source_combo.findData(self.accent_source_pref)))
        self.accent_source_combo.currentIndexChanged.connect(self._on_accent_source_changed)
        accent_src_row.addWidget(self.accent_source_combo)
        self.accent_preview_dot = StatusDot(self.palette.accent)
        accent_src_row.addWidget(self.accent_preview_dot)
        self.accent_detected_label = QLabel()
        self.accent_detected_label.setObjectName('subtitle')
        accent_src_row.addWidget(self.accent_detected_label)
        accent_src_row.addStretch()
        self.accent_refresh_btn = self.button(accent_src_row, self.t('settings.accent_refresh'), self.refresh_system_accent)
        ag.addWidget(self.settings_accent_label, 2, 0)
        ag.addLayout(accent_src_row, 2, 1)

        swatch_row = QHBoxLayout()
        swatch_row.setSpacing(8)
        for name, hex_val in theme.ACCENT_PRESETS:
            sw = QPushButton()
            sw.setFixedSize(28, 28)
            sw.setToolTip(f'{name} ({hex_val})')
            sw.setCursor(Qt.PointingHandCursor)
            sw.clicked.connect(lambda _, h=hex_val: self._pick_swatch_accent(h))
            swatch_row.addWidget(sw)
            self._accent_swatch_buttons.append((sw, name, hex_val))
        swatch_row.addSpacing(8)
        self.accent_pick_btn = self.button(swatch_row, self.t('settings.accent_pick'), self._pick_custom_accent)
        swatch_row.addStretch()
        ag.addLayout(swatch_row, 3, 1)

        ag.setColumnStretch(1, 1)
        ac.addLayout(ag)
        cl.addWidget(app_card)

        # Card 2: Effects (Weather)
        fx_card = QFrame()
        fx_card.setObjectName('card')
        fx_card.setProperty('weatherSurface', True)
        fx_card.setProperty('weatherRadius', 12)
        fx_card.setProperty('weatherKey', 'settings-effects')
        fc = QVBoxLayout(fx_card)
        fc.setContentsMargins(20, 16, 20, 16)
        fc.setSpacing(8)
        self.settings_effects_title = QLabel(self.t('settings.section.effects'))
        self.settings_effects_title.setObjectName('railTitle')
        fc.addWidget(self.settings_effects_title)

        w_row = QHBoxLayout()
        w_row.setSpacing(16)
        self.settings_weather_label = QLabel(self.t('settings.weather'))
        self.settings_weather_label.setObjectName('subtitle')
        w_row.addWidget(self.settings_weather_label)
        self.weather_mode = QComboBox()
        self.weather_mode.setAccessibleName(self.t('settings.weather'))
        self.weather_mode.setMinimumWidth(180)
        for mode, key in [
            ('off', 'settings.weather_off'),
            ('snow', 'settings.weather_snow'),
            ('rain', 'settings.weather_rain'),
            ('ambient', 'settings.weather_ambient'),
            ('telemetry', 'settings.weather_telemetry'),
        ]:
            self.weather_mode.addItem(self.t(key), mode)
        w_row.addWidget(self.weather_mode)
        w_row.addStretch()
        fc.addLayout(w_row)

        self.weather_hint = QLabel(self.t('settings.weather_hint'))
        self.weather_hint.setObjectName('subtitle')
        self.weather_hint.setWordWrap(True)
        fc.addWidget(self.weather_hint)
        cl.addWidget(fx_card)

        # Card 3: System & Runtime Info (read-only)
        rt_card = QFrame()
        rt_card.setObjectName('card')
        rt_card.setProperty('weatherSurface', True)
        rt_card.setProperty('weatherRadius', 12)
        rt_card.setProperty('weatherKey', 'settings-runtime')
        rc = QVBoxLayout(rt_card)
        rc.setContentsMargins(20, 16, 20, 16)
        rc.setSpacing(12)
        self.settings_runtime_title = QLabel(self.t('settings.section.runtime'))
        self.settings_runtime_title.setObjectName('railTitle')
        rc.addWidget(self.settings_runtime_title)

        rg = QGridLayout()
        rg.setHorizontalSpacing(16)
        rg.setVerticalSpacing(8)
        self.runtime_platform_lbl = QLabel(self.t('settings.runtime.platform'))
        self.runtime_platform_lbl.setObjectName('subtitle')
        self.runtime_platform_val = QLabel('Windows' if platform_compat.IS_WINDOWS else 'Linux')
        rg.addWidget(self.runtime_platform_lbl, 0, 0)
        rg.addWidget(self.runtime_platform_val, 0, 1)

        self.runtime_api_lbl = QLabel(self.t('settings.runtime.api'))
        self.runtime_api_lbl.setObjectName('subtitle')
        self.runtime_api_val = QLabel('—')
        rg.addWidget(self.runtime_api_lbl, 1, 0)
        rg.addWidget(self.runtime_api_val, 1, 1)

        self.runtime_accent_lbl = QLabel(self.t('settings.runtime.accent'))
        self.runtime_accent_lbl.setObjectName('subtitle')
        self.runtime_accent_val = QLabel(f'{self.palette.source_label} · {self.palette.accent.upper()}')
        rg.addWidget(self.runtime_accent_lbl, 2, 0)
        rg.addWidget(self.runtime_accent_val, 2, 1)

        self._win_runtime_widgets: list[QWidget] = []
        if platform_compat.IS_WINDOWS:
            self.runtime_winws_lbl = QLabel(self.t('settings.runtime.winws'))
            self.runtime_winws_lbl.setObjectName('subtitle')
            self.runtime_winws_val = QLabel('—')
            self.runtime_winws_val.setWordWrap(True)
            rg.addWidget(self.runtime_winws_lbl, 3, 0)
            rg.addWidget(self.runtime_winws_val, 3, 1)

            self.runtime_windivert_lbl = QLabel(self.t('settings.runtime.windivert'))
            self.runtime_windivert_lbl.setObjectName('subtitle')
            self.runtime_windivert_val = QLabel('—')
            rg.addWidget(self.runtime_windivert_lbl, 4, 0)
            rg.addWidget(self.runtime_windivert_val, 4, 1)

            self.runtime_admin_lbl = QLabel(self.t('settings.runtime.admin'))
            self.runtime_admin_lbl.setObjectName('subtitle')
            self.runtime_admin_val = QLabel('—')
            rg.addWidget(self.runtime_admin_lbl, 5, 0)
            rg.addWidget(self.runtime_admin_val, 5, 1)
            self._win_runtime_widgets.extend([
                self.runtime_winws_lbl, self.runtime_winws_val,
                self.runtime_windivert_lbl, self.runtime_windivert_val,
                self.runtime_admin_lbl, self.runtime_admin_val,
            ])

        rg.setColumnStretch(1, 1)
        rc.addLayout(rg)
        cl.addWidget(rt_card)
        cl.addStretch()

        scroll.setWidget(container)
        page.addWidget(scroll, 1)

    def _retranslate_settings(self):
        self.settings_appearance_title.setText(self.t('settings.section.appearance'))
        self.settings_lang_label.setText(self.t('settings.language'))
        self.language_combo.blockSignals(True)
        self.language_combo.setItemText(0, self.t('settings.language_auto'))
        self.language_combo.blockSignals(False)
        self.settings_theme_label.setText(self.t('settings.theme_mode'))
        self.theme_mode_combo.blockSignals(True)
        self.theme_mode_combo.setItemText(0, self.t('settings.theme_auto'))
        self.theme_mode_combo.setItemText(1, self.t('settings.theme_dark'))
        self.theme_mode_combo.setItemText(2, self.t('settings.theme_light'))
        self.theme_mode_combo.blockSignals(False)
        self.settings_accent_label.setText(self.t('settings.accent_source'))
        self.accent_source_combo.blockSignals(True)
        self.accent_source_combo.setItemText(0, self.t('settings.accent_auto'))
        self.accent_source_combo.setItemText(1, self.t('settings.accent_custom'))
        self.accent_source_combo.blockSignals(False)
        self.accent_refresh_btn.setText(self.t('settings.accent_refresh'))
        self.accent_pick_btn.setText(self.t('settings.accent_pick'))
        self.settings_effects_title.setText(self.t('settings.section.effects'))
        self.settings_weather_label.setText(self.t('settings.weather'))
        self.weather_mode.blockSignals(True)
        self.weather_mode.setItemText(0, self.t('settings.weather_off'))
        self.weather_mode.setItemText(1, self.t('settings.weather_snow'))
        self.weather_mode.setItemText(2, self.t('settings.weather_rain'))
        if self.weather_mode.count() > 3:
            self.weather_mode.setItemText(3, self.t('settings.weather_ambient'))
        if self.weather_mode.count() > 4:
            self.weather_mode.setItemText(4, self.t('settings.weather_telemetry'))
        self.weather_mode.blockSignals(False)
        if hasattr(self, 'metric_strategy_lbl'):
            self.metric_strategy_lbl.setText(self.t('home.metric.strategy'))
            self.metric_health_lbl.setText(self.t('home.metric.health'))
            self.metric_latency_lbl.setText(self.t('home.metric.latency'))
        self.weather_hint.setText(self.t('settings.weather_hint'))
        self.settings_runtime_title.setText(self.t('settings.section.runtime'))
        self.runtime_platform_lbl.setText(self.t('settings.runtime.platform'))
        self.runtime_api_lbl.setText(self.t('settings.runtime.api'))
        self.runtime_accent_lbl.setText(self.t('settings.runtime.accent'))
        if platform_compat.IS_WINDOWS:
            self.runtime_winws_lbl.setText(self.t('settings.runtime.winws'))
            self.runtime_windivert_lbl.setText(self.t('settings.runtime.windivert'))
            self.runtime_admin_lbl.setText(self.t('settings.runtime.admin'))
        self._refresh_accent_ui()
        self._update_runtime_info()

    def _update_runtime_info(self, *, allow_local_probe: bool = False):
        if not hasattr(self, 'runtime_api_val'):
            return
        api = self.state.get('api_version', 0)
        self.runtime_api_val.setText(f'API v{api}' if api else self.t('app.conn.viewer'))
        self.runtime_accent_val.setText(f'{self.palette.source_label} · {self.palette.accent.upper()}')
        if platform_compat.IS_WINDOWS:
            info = self.state.get('winws_info')
            if not isinstance(info, dict):
                if self._local_winws_info is None and allow_local_probe:
                    try:
                        self._local_winws_info = WinZapretController().status().to_dict()
                    except Exception:
                        self._local_winws_info = {}
                info = self._local_winws_info or {}
            self.runtime_winws_val.setText(info.get('winws_path') or self.t('settings.windows_info_missing'))
            self.runtime_windivert_val.setText(
                self.t('settings.runtime.found') if info.get('windivert_found') else self.t('settings.runtime.missing')
            )
            self.runtime_admin_val.setText(
                self.t('settings.runtime.yes') if info.get('is_admin') else self.t('settings.runtime.no')
            )

    def _on_language_changed(self, _index: int):
        pref = self.language_combo.currentData()
        if not pref:
            return
        self.lang_pref = pref
        self.lang = i18n.resolve_language(pref)
        self.weather_settings.setValue('ui/language', pref)
        self.retranslate_ui()

    def _on_theme_mode_changed(self, _index: int):
        mode = self.theme_mode_combo.currentData()
        if mode not in ('auto', 'dark', 'light'):
            return
        self.theme_mode_pref = mode
        self.weather_settings.setValue('ui/theme_mode', mode)
        self.apply_theme()

    def _on_accent_source_changed(self, _index: int):
        src = self.accent_source_combo.currentData()
        if src not in ('auto', 'custom'):
            return
        self.accent_source_pref = src
        self.weather_settings.setValue('ui/accent_source', src)
        self.apply_theme()

    def _pick_swatch_accent(self, hex_val: str):
        norm = theme.normalize_hex(hex_val)
        if not norm:
            return
        self.accent_source_pref = 'custom'
        self.custom_accent_pref = norm
        self.weather_settings.setValue('ui/accent_source', 'custom')
        self.weather_settings.setValue('ui/custom_accent', norm)
        self.accent_source_combo.blockSignals(True)
        self.accent_source_combo.setCurrentIndex(max(0, self.accent_source_combo.findData('custom')))
        self.accent_source_combo.blockSignals(False)
        self.apply_theme()

    def _pick_custom_accent(self):
        color = QColorDialog.getColor(QColor(self.palette.accent), self, self.t('settings.accent_source'))
        if color.isValid():
            self._pick_swatch_accent(color.name())

    def refresh_system_accent(self):
        qt_app = QApplication.instance()
        self.detected_theme = theme.detect_system_theme(qpalette=qt_app.palette() if qt_app else None)
        self.accent_source_pref = 'auto'
        self.weather_settings.setValue('ui/accent_source', 'auto')
        self.accent_source_combo.blockSignals(True)
        self.accent_source_combo.setCurrentIndex(max(0, self.accent_source_combo.findData('auto')))
        self.accent_source_combo.blockSignals(False)
        self.apply_theme()

    # ------------------------------------------------------------------
    # Interval controls sync
    # ------------------------------------------------------------------

    def _sync_interval_enabled(self, checked: bool):
        self.interval_preset.setEnabled(bool(checked))
        self.interval_minutes.setEnabled(bool(checked))

    def _on_interval_preset_changed(self, _index: int):
        mins = self.interval_preset.currentData()
        if mins is not None:
            self.interval_minutes.blockSignals(True)
            self.interval_minutes.setValue(int(mins))
            self.interval_minutes.blockSignals(False)

    def _on_interval_spin_changed(self, value: int):
        idx = self.interval_preset.findData(int(value))
        if idx < 0:
            idx = self.interval_preset.findData(None)
        self.interval_preset.blockSignals(True)
        if idx >= 0:
            self.interval_preset.setCurrentIndex(idx)
        self.interval_preset.blockSignals(False)

    def _set_interval_minutes(self, value: int):
        clamped = max(5, min(1440, int(value)))
        self.interval_minutes.blockSignals(True)
        self.interval_minutes.setValue(clamped)
        self.interval_minutes.blockSignals(False)
        self._on_interval_spin_changed(clamped)

    # ------------------------------------------------------------------
    # Weather & layout helpers
    # ------------------------------------------------------------------

    def change_weather_mode(self, _index):
        mode = self.weather_mode.currentData()
        if mode not in WEATHER_MODES:
            return
        self.weather_layer.set_mode(mode)
        self.weather_settings.setValue('weather/mode', mode)

    def page(self, title_key: str, subtitle_key: str) -> QVBoxLayout:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 4, 0, 0)
        v.setSpacing(12)
        title_lbl = QLabel(self.t(title_key))
        title_lbl.setObjectName('heading')
        title_lbl.setWordWrap(True)
        sub_lbl = QLabel(self.t(subtitle_key))
        sub_lbl.setObjectName('subtitle')
        sub_lbl.setWordWrap(True)
        hdr_box = QVBoxLayout()
        hdr_box.setContentsMargins(0, 0, 0, 0)
        hdr_box.setSpacing(4)
        hdr_box.addWidget(title_lbl)
        hdr_box.addWidget(sub_lbl)
        v.addLayout(hdr_box)
        self._page_headers.append((title_lbl, sub_lbl, title_key, subtitle_key))
        self.stack.addWidget(w)
        return v

    def button(self, layout, text, fn, primary=False):
        b = QPushButton(text)
        b.clicked.connect(fn)
        if primary:
            b.setObjectName('primary')
        layout.addWidget(b)
        return b

    def navigate(self, row):
        if 0 <= row < self.stack.count():
            changed = self.stack.currentIndex() != row
            self.stack.setCurrentIndex(row)
            if changed:
                self._animate_page_enter()

    def _clear_page_fade(self):
        if self._page_fade_anim is not None:
            self._page_fade_anim.stop()
            self._page_fade_anim = None
        if self._fading_widget is not None:
            try:
                self._fading_widget.setGraphicsEffect(None)
            except RuntimeError:
                pass
            self._fading_widget = None

    def _animate_page_enter(self):
        self._clear_page_fade()
        if os.environ.get('QT_QPA_PLATFORM') == 'offscreen' or '--screenshot' in sys.argv:
            return
        widget = self.stack.currentWidget()
        if widget is None or not self.isVisible():
            return
        effect = QGraphicsOpacityEffect(widget)
        effect.setOpacity(0.35)
        widget.setGraphicsEffect(effect)
        self._fading_widget = widget
        anim = QPropertyAnimation(effect, b'opacity', self)
        anim.setDuration(140)
        anim.setStartValue(0.35)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.finished.connect(self._clear_page_fade)
        self._page_fade_anim = anim
        anim.start()

    def apply_view_mode(self):
        simple = not self.detailed_mode.isChecked()
        for row in (2, 4):
            self.nav.item(row).setHidden(simple)
        if simple and self.nav.currentRow() in (2, 4):
            self.nav.setCurrentRow(0)

    def view_mode_changed(self, _checked):
        self.preferences_dirty = True
        self.apply_view_mode()

    def save_preferences(self):
        if self.state.get('api_version', 0) < 3:
            self.error(self.t('err.api3'))
            return
        self.call('preferences', favorites=sorted(self.favorites), simple_mode=not self.detailed_mode.isChecked())

    def toggle_favorite(self):
        try:
            strategy = self.selected(self.presets)
        except ValueError as e:
            self.error(str(e))
            return
        if strategy in self.favorites:
            self.favorites.remove(strategy)
        else:
            self.favorites.add(strategy)
        self.preferences_dirty = True
        self.update_favorite_button()
        self.filter_strategies()

    def update_favorite_button(self):
        if not hasattr(self, 'favorite_button'):
            return
        try:
            strategy = self.selected(self.presets)
        except (ValueError, AttributeError):
            strategy = None
        self.favorite_button.setText(self.t('strategies.fav_remove') if strategy in self.favorites else self.t('strategies.fav_add'))
        if hasattr(self, 'delete_custom_strategy_btn'):
            can_del = (
                self.state.get('api_version', 0) >= 8
                and isinstance(strategy, str)
                and strategy.startswith('custom-')
                and strategy != self.state.get('strategy')
                and not self.inflight
                and not self.state.get('busy')
            )
            self.delete_custom_strategy_btn.setEnabled(bool(can_del))

    def update_favorite_services(self, changed=None):
        if not hasattr(self, 'favorite_services_list') or not hasattr(self, 'services'):
            return
        if changed is not None and changed.column() == 1 and changed.checkState() == Qt.Checked:
            monitor = self.services.item(changed.row(), 0)
            if monitor and monitor.checkState() != Qt.Checked:
                monitor.setCheckState(Qt.Checked)
        elif changed is not None and changed.column() == 0 and changed.checkState() != Qt.Checked:
            favorite = self.services.item(changed.row(), 1)
            if favorite and favorite.checkState() == Qt.Checked:
                favorite.setCheckState(Qt.Unchecked)
        selected = self.favorite_services_list.currentItem()
        selected_id = selected.data(Qt.UserRole) if selected else None
        rows = []
        table_ready = self.services.rowCount() > 0 and self.services.item(0, 1) is not None
        for row in range(self.services.rowCount()):
            favorite = self.services.item(row, 1)
            name = self.services.item(row, 2)
            if favorite and name and favorite.checkState() == Qt.Checked:
                rows.append((name.data(Qt.UserRole), name.text()))
        if not table_ready:
            cat = {item['id']: item['name'] for item in self.state.get('catalog', [])}
            rows = [(service_id, cat.get(service_id, service_id)) for service_id in self.state.get('favorite_services', [])]
        results = self.state.get('results', {})
        self.favorite_services_list.blockSignals(True)
        self.favorite_services_list.clear()
        for service_id, name in rows:
            points = results.get(service_id, [])
            status = (
                self.t('services.untested')
                if not points
                else self.t('services.available_ratio', passed=sum(bool(point.get('ok')) for point in points), total=len(points))
            )
            item = QListWidgetItem(f'{name} · {status}')
            item.setData(Qt.UserRole, service_id)
            item.setToolTip(f'{name} · {status}')
            self.favorite_services_list.addItem(item)
        if not rows:
            empty_text = self.t('home.rail.favorites_empty')
            item = QListWidgetItem(empty_text)
            item.setData(Qt.UserRole, None)
            item.setToolTip(empty_text)
            self.favorite_services_list.addItem(item)
        restore = next(
            (i for i in range(self.favorite_services_list.count()) if self.favorite_services_list.item(i).data(Qt.UserRole) == selected_id),
            0,
        )
        self.favorite_services_list.setCurrentRow(restore)
        self.favorite_services_list.blockSignals(False)
        self.update_favorite_service_button()

    def update_favorite_service_button(self):
        if not hasattr(self, 'favorite_service_check_button'):
            return
        item = self.favorite_services_list.currentItem()
        service_id = item.data(Qt.UserRole) if item else None
        self.favorite_service_check_button.setEnabled(bool(service_id) and not self.inflight and not self.state.get('busy'))

    def check_selected_favorite_service(self):
        item = self.favorite_services_list.currentItem()
        service_id = item.data(Qt.UserRole) if item else None
        if service_id:
            self.call('check', services=[service_id])

    def notify_transitions(self, state):
        active = bool(state.get('zapret_active'))
        cat = {item['id']: item['name'] for item in state.get('catalog', [])}
        results = state.get('results', {})
        monitored = set(state.get('services', []))
        failed = {
            service_id for service_id in monitored
            if results.get(service_id) and not all(point.get('ok', False) for point in results[service_id])
        }
        manual_check_at = state.get('last_manual_check_at', 0)
        previous = self.notification_snapshot
        if previous is None:
            self.notification_snapshot = (active, failed, manual_check_at)
            return
        previous_active, previous_failed, previous_manual_check_at = previous
        if state.get('busy') in {'check', 'check_failed'}:
            self.notification_snapshot = (active, failed, previous_manual_check_at)
            return
        self.notification_snapshot = (active, failed, manual_check_at)
        if not state.get('notifications', True):
            return
        if manual_check_at and manual_check_at != previous_manual_check_at:
            points = [point for service_id in monitored for point in results.get(service_id, [])]
            passing = sum(bool(point.get('ok', False)) for point in points)
            video = next((point for point in results.get('youtube', []) if point.get('url') == 'YouTube video CDN'), None)
            summary = self.t('notify.check_done', passing=passing, total=len(points)) if points else self.t('notify.check_empty')
            if video is not None:
                summary += ' ' + (self.t('notify.yt_ok') if video.get('ok') else self.t('notify.yt_fail'))
            warning = passing < len(points) or bool(video is not None and not video.get('ok'))
            icon = QSystemTrayIcon.MessageIcon.Warning if warning else QSystemTrayIcon.MessageIcon.Information
            self.tray.showMessage('Zhub', summary, icon, 8000)
            return
        events = []
        if previous_active and not active and state.get('mode') == 'zapret':
            events.append(self.t('notify.zapret_stopped'))
        elif not previous_active and active and state.get('mode') == 'zapret':
            events.append(self.t('notify.zapret_started'))
        new_failures = failed - previous_failed
        recovered = (previous_failed - failed) & monitored
        if new_failures:
            events.append(self.t('notify.failures', services=', '.join(cat.get(sid, sid) for sid in sorted(new_failures))))
        if recovered:
            events.append(self.t('notify.recovered', services=', '.join(cat.get(sid, sid) for sid in sorted(recovered))))
        if events:
            warning = bool(new_failures or (previous_active and not active and state.get('mode') == 'zapret'))
            icon = QSystemTrayIcon.MessageIcon.Warning if warning else QSystemTrayIcon.MessageIcon.Information
            self.tray.showMessage('Zhub', '\n'.join(events), icon, 8000)

    def check_installation(self):
        def diagnose():
            if self.state.get('api_version', 0) < 3:
                return local_diagnose()
            try:
                return rpc({'op': 'diagnose'})
            except Exception:
                return local_diagnose()
        self.task(diagnose, self.show_diagnostics)

    def show_diagnostics(self, report):
        lines = []
        for check in report.get('checks', []):
            marker = '[OK]' if check.get('ok') else '[!]'
            lines.append(f"{marker}  {check.get('label', 'Check')} — {check.get('detail', '')}")
        box = QMessageBox(self)
        box.setWindowTitle(self.t('diag.title'))
        box.setText(self.t('diag.ok') if report.get('ok') else self.t('diag.fail'))
        box.setInformativeText('\n'.join(lines) or self.t('diag.empty'))
        box.setStandardButtons(QMessageBox.StandardButton.Ok)
        box.exec()
        self.banner.setText(self.t('diag.banner_ok') if report.get('ok') else self.t('diag.banner_fail'))

    def format_comparison_side(self, side):
        if not side:
            return self.t('history.no_data')
        latency = self.t('app.ms_suffix', ms=side['median_ms']) if side.get('median_ms') is not None else ''
        return self.t(
            'history.side_format',
            strategy=side.get('strategy', '—'),
            passed=side.get('passed', 0),
            total=side.get('total', 0),
            latency=latency,
        )

    def show_history_comparison(self, row, _column=0):
        item = self.history.item(row, 0)
        entry = item.data(Qt.UserRole) if item else None
        comparison = (entry or {}).get('comparison') or {}
        if not comparison:
            self.history_detail.setText((entry or {}).get('message', self.t('history.no_comparison')))
            return
        before = self.format_comparison_side(comparison.get('before'))
        after = self.format_comparison_side(comparison.get('after'))
        self.history_detail.setText(self.t('history.compare_format', before=before, after=after))

    def table(self, headers):
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        t.verticalHeader().hide()
        t.verticalHeader().setDefaultSectionSize(44)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setSelectionMode(QAbstractItemView.SingleSelection)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.setShowGrid(False)
        return t

    def task(self, fn, success, error=None):
        t = Task(fn)
        self.tasks.append(t)
        t.done.connect(success)
        t.failed.connect(error or self.error)
        t.finished.connect(lambda: self.tasks.remove(t))
        t.finished.connect(t.deleteLater)
        t.start()

    def error(self, message):
        QMessageBox.warning(self, self.t('err.title'), message)

    def call(self, op, **args):
        if self.inflight and op != 'cancel':
            self.error(self.t('err.busy'))
            return
        api = self.state.get('api_version', 0)
        if op in {'failover', 'rules'} and api < 2:
            self.error(self.t('err.api2'))
            return
        if op in {'preferences', 'check_failed', 'undo_strategy'} and api < 3:
            self.error(self.t('err.api3'))
            return
        if op == 'check' and args.get('services') and api < 4:
            self.error(self.t('err.api4'))
            return
        if op == 'import' and self.state and api < 6:
            self.error(self.t('err.api6'))
            return
        if op == 'ping_vpn' and api < 7:
            self.error(self.t('err.api7_ping'))
            return
        if op == 'settings' and api < 7:
            self.error(self.t('err.api7_settings'))
            return
        if op in {'backup_export', 'backup_import'} and api < 5:
            self.error(self.t('err.api5'))
            return
        if op in {'zapret_config_save', 'zapret_strategy_save', 'zapret_strategy_delete'} and api < 8:
            self.error(self.t('err.api8'))
            return
        if op != 'cancel':
            self.inflight = True
        self.banner.setText(self.t('home.banner.busy'))
        self.update_controls()

        def done(s):
            if op != 'cancel':
                self.inflight = False
            import_summary = s.pop('import_summary', None) if op == 'import' and isinstance(s, dict) else None
            if isinstance(s, dict):
                s['busy'] = ''
            if op == 'preferences':
                self.preferences_dirty = False
            self.render(s)
            if op == 'rules':
                self.populate_apps(s.get('rules', []))
            if op == 'import':
                self.link.clear()
            if op == 'zapret_config_save':
                self.banner.setText(self.t('config.saved'))
            if op == 'zapret_strategy_save':
                self._populate_zapret_templates()
                self.banner.setText(self.t('config.strategy_saved', name=args.get('name', '')))
            if op == 'zapret_strategy_delete':
                self._populate_zapret_templates()
                self.banner.setText(self.t('config.strategy_deleted'))
            if op == 'ping_vpn':
                result = s.get('vpn_pings', {}).get(args.get('id'), {})
                if result.get('ok'):
                    latency = (
                        self.t('app.ms_under_1')
                        if result.get('under_1ms')
                        else (self.t('app.ms_value', ms=result['ms']) if result.get('ms') is not None else self.t('vpn.ping.ok'))
                    )
                    self.banner.setText(self.t('vpn.ping.banner_ok', latency=latency))
                else:
                    self.banner.setText(self.t('vpn.ping.banner_fail'))
            if import_summary is not None:
                accepted = int(import_summary.get('accepted', 0))
                skipped = int(import_summary.get('skipped', 0))
                message = self.t('vpn.import_accepted', accepted=accepted)
                if skipped:
                    message += self.t('vpn.import_skipped', skipped=skipped)
                self.banner.setText(message)
                if skipped:
                    QMessageBox.warning(self, self.t('vpn.import_title'), message)
                else:
                    QMessageBox.information(self, self.t('vpn.import_title'), message)

        def failed(message):
            if op != 'cancel':
                self.inflight = False
            self.update_controls()
            self.error(message)
            self.refresh()

        self.task(lambda: rpc({'op': op, **args}), done, failed)

    def refresh(self):
        if self.polling:
            return
        self.polling = True

        def good(s):
            self.polling = False
            self.render(s)

        def bad(_e):
            self.polling = False
            self.connection.setText(self.t('app.conn.unavailable'))
            self.banner.setText(self.t('home.banner.service_unreachable'))
            if not self.state:
                self.render({
                    'catalog': [{k: v for k, v in c.items() if k != 'domains'} | {'domain_count': len(c['domains'])} for c in catalog()],
                    'strategies': strategies(),
                    'profiles': [],
                    'rules': [],
                    'services': [c['id'] for c in catalog() if c['monitor']],
                })
            self.power.setEnabled(False)

        self.task(lambda: rpc({'op': 'status'}), good, bad)

    def select_mode(self, key):
        self.mode = key
        for k, b in self.mode_buttons.items():
            b.setChecked(k == key)
        self.server_box.setVisible(key == 'vpn')
        if hasattr(self, 'metric_strip'):
            self.metric_strip.setVisible(key == 'zapret')
        self.favorite_services_list.setVisible(key == 'zapret')
        if hasattr(self, 'weather_layer'):
            self.weather_layer.refresh_surfaces()
        self.update_controls()

    def update_controls(self):
        if not hasattr(self, 'power'):
            return
        api = self.state.get('api_version', 0)
        busy = bool(self.inflight or self.state.get('busy'))
        installed = bool(self.state.get('installed'))
        caps = self.state.get('capabilities') or {'zapret': True, 'vpn': not platform_compat.IS_WINDOWS}
        vpn_supported = bool(caps.get('vpn', not platform_compat.IS_WINDOWS))

        active = self.state.get('mode') == 'vpn' if self.mode == 'vpn' else self.state.get('zapret_active', False)
        self.power.set_active(active)
        self.power.setEnabled(installed and not busy)
        if hasattr(self, 'status_label'):
            if active:
                self.status_label.setText(self.t('home.status.vpn_on') if self.mode == 'vpn' else self.t('home.status.zapret_on'))
            else:
                self.status_label.setText(self.t('home.status.vpn_off') if self.mode == 'vpn' else self.t('home.status.zapret_off'))
        self.power_hint.setText(self.t('home.hint.vpn') if self.mode == 'vpn' else self.t('home.hint.zapret'))
        if hasattr(self, 'home_vpn_win_note'):
            self.home_vpn_win_note.setVisible(not vpn_supported)
        if hasattr(self, 'vpn_platform_note'):
            self.vpn_platform_note.setVisible(not vpn_supported)
        if hasattr(self, 'network_button'):
            self.network_button.setEnabled(not self.network_check_running and not busy)
        if hasattr(self, 'export_backup_button'):
            can_backup = api >= 5 and not self.backup_running and not busy
            self.export_backup_button.setEnabled(can_backup)
            self.import_backup_button.setEnabled(can_backup)
        if hasattr(self, 'tray_power'):
            self.tray_power.setText(self.t('tray.zapret_off') if self.state.get('zapret_active') else self.t('tray.zapret_on'))
            self.tray_power.setEnabled(self.power.isEnabled())
            self.tray_vpn.setText(self.t('tray.vpn_connected') if self.state.get('mode') == 'vpn' else self.t('tray.vpn_on'))
            self.tray_vpn.setEnabled(installed and self.state.get('mode') != 'vpn' and not busy)
            self.tray_check.setEnabled(installed and not busy)
            self.tray_retry.setEnabled(installed and api >= 3 and not busy)
            can_scan = api >= 2 and self.state.get('mode') == 'zapret' and self.state.get('zapret_active') and not busy
            self.tray_scan.setEnabled(can_scan)
            self.scan_button.setEnabled(can_scan)
            if hasattr(self, 'quick_scan_button'):
                self.quick_scan_button.setEnabled(can_scan)
            can_undo = api >= 3 and self.state.get('undo_available', False) and self.state.get('zapret_active') and not busy
            self.tray_undo.setEnabled(bool(can_undo))
            self.tray.setToolTip(self.t('tray.tooltip_on') if self.state.get('zapret_active') else self.t('tray.tooltip_off'))
        if hasattr(self, 'undo_button'):
            can_undo = api >= 3 and self.state.get('undo_available', False) and self.state.get('zapret_active') and not busy
            self.undo_button.setEnabled(bool(can_undo))
        if hasattr(self, 'save_prefs_button'):
            self.save_prefs_button.setEnabled(not busy)
            self.detailed_mode.setEnabled(not busy)
            self.favorite_button.setEnabled(not busy)
        if hasattr(self, 'retry_failed_button'):
            has_failed = any(points and not all(p.get('ok', False) for p in points) for points in self.state.get('results', {}).values())
            self.retry_failed_button.setEnabled(api >= 3 and has_failed and not busy)
        if hasattr(self, 'favorite_service_check_button'):
            self.update_favorite_service_button()
        if hasattr(self, 'save_monitor_button'):
            self.save_monitor_button.setEnabled(api >= 7 and not busy)
            self.save_monitor_button.setToolTip(self.t('services.save_tip_api7') if api < 7 else '')
        if hasattr(self, 'ping_vpn_button'):
            self.update_ping_button()
        if hasattr(self, 'zapret_apply_btn'):
            can_v8 = api >= 8 and not busy
            self.zapret_apply_btn.setEnabled(can_v8)
            self.zapret_save_strategy_btn.setEnabled(can_v8)
        self.update_favorite_button()
        self._update_status_dot()

    def update_ping_button(self):
        if not hasattr(self, 'ping_vpn_button'):
            return
        selected = 0 <= self.vpns.currentRow() < self.vpns.rowCount()
        ready = self.state.get('api_version', 0) >= 7 and selected and not self.inflight and not self.state.get('busy')
        self.ping_vpn_button.setEnabled(bool(ready))

    def toggle_zapret(self):
        self.call('mode', mode='off' if self.state.get('zapret_active') else 'zapret')

    def tray_connect_vpn(self):
        if self.state.get('mode') == 'vpn':
            return
        self.select_mode('vpn')
        profile_id = self.home_servers.currentData()
        if profile_id:
            self.call('vpn', id=profile_id)
        else:
            self.showNormal()
            self.nav.setCurrentRow(3)
            self.banner.setText(self.t('home.banner.tray_add_vpn'))

    def check_network(self):
        self.network_check_running = True
        self.network_button.setEnabled(False)

        def failed(message):
            self.network_check_running = False
            self.network_button.setEnabled(True)
            self.error(message)

        self.task(lambda: diagnose_network(self.state.get('mode', 'off')), self.show_network_report, failed)

    def route_summary(self, route):
        if not route.get('ok'):
            return self.t('net.route_missing', detail=route.get('detail', ''))
        pieces = [route.get('device', '—')]
        if route.get('gateway'):
            pieces.append('gw ' + str(route['gateway']))
        if route.get('source'):
            pieces.append('src ' + str(route['source']))
        if route.get('table') and route['table'] not in {'main', 254}:
            pieces.append('table ' + str(route['table']))
        return ' · '.join(pieces)

    def show_network_report(self, report):
        self.network_check_running = False
        self.network_button.setEnabled(True)
        mode_map = {'zapret': 'Zapret', 'vpn': 'VPN Hub', 'off': 'Off'}
        mode = mode_map.get(report.get('mode'), '—')
        lines = [
            self.t('net.mode_line', mode=mode),
            '',
            self.t('net.routes_header'),
            'IPv4 1.1.1.1 · ' + self.route_summary(report.get('internet_route', {})),
            'IPv6 Cloudflare · ' + self.route_summary(report.get('ipv6_route', {})),
            '',
            self.t('net.dns_header'),
        ]
        for item in report.get('dns_servers', []):
            lines.append(item['address'] + ' · ' + self.route_summary(item.get('route', {})))
        if not report.get('dns_servers'):
            lines.append(self.t('net.no_dns_windows') if platform_compat.IS_WINDOWS else self.t('net.no_dns'))
        lines.extend(['', '', report.get('note', '')])
        QMessageBox.information(self, self.t('net.title'), '\n'.join(lines))

    def backup_password(self, confirm=False):
        password, ok = QInputDialog.getText(
            self, self.t('backup.pw_title'), self.t('backup.pw_prompt'), QLineEdit.Password
        )
        if not ok:
            return None
        if len(password) < 12:
            self.error(self.t('backup.pw_short'))
            return None
        if confirm:
            repeated, ok = QInputDialog.getText(
                self, self.t('backup.pw_confirm_title'), self.t('backup.pw_confirm_prompt'), QLineEdit.Password
            )
            if not ok:
                return None
            if password != repeated:
                self.error(self.t('backup.pw_mismatch'))
                return None
        return password

    def export_backup(self):
        if self.state.get('api_version', 0) < 5:
            self.error(self.t('err.api5'))
            return
        path, _ = QFileDialog.getSaveFileName(
            self, self.t('backup.save_title'), str(Path.home() / 'zhub-backup.zhub'), self.t('backup.filter')
        )
        if not path:
            return
        password = self.backup_password(confirm=True)
        if password is None:
            return
        self.backup_running = True
        self.export_backup_button.setEnabled(False)
        self.import_backup_button.setEnabled(False)

        def saved(result):
            self.backup_running = False
            self.export_backup_button.setEnabled(True)
            self.import_backup_button.setEnabled(True)
            try:
                blob = base64.b64decode(result['encrypted'], validate=True)
            except Exception:
                self.error('Служба вернула некорректный файл резервной копии.')
                return
            from .backup import MAX_BACKUP_SIZE
            if len(blob) > MAX_BACKUP_SIZE:
                self.error('Резервная копия превышает допустимый размер.')
                return
            target = QSaveFile(path)
            target.setDirectWriteFallback(False)
            if not target.open(QIODevice.WriteOnly):
                self.error('Не удалось создать файл резервной копии.')
                return
            if target.write(blob) != len(blob):
                target.cancelWriting()
                self.error('Не удалось записать резервную копию целиком.')
                return
            if not target.commit():
                self.error('Не удалось сохранить резервную копию.')
                return
            try:
                platform_compat.harden_permissions(Path(path), owner_only=True)
            except OSError:
                self.error('Копия сохранена. Не удалось установить закрытые права доступа.')
                return
            self.banner.setText(self.t('backup.saved'))

        def failed(message):
            self.backup_running = False
            self.export_backup_button.setEnabled(True)
            self.import_backup_button.setEnabled(True)
            self.error(message)

        self.task(lambda: rpc({'op': 'backup_export', 'passphrase': password}), saved, failed)

    def import_backup(self):
        if self.state.get('api_version', 0) < 5:
            self.error(self.t('err.api5'))
            return
        if self.state.get('mode') == 'vpn':
            self.error(self.t('err.vpn_disconnect_first'))
            return
        path, _ = QFileDialog.getOpenFileName(
            self, self.t('backup.open_title'), str(Path.home()), self.t('backup.filter')
        )
        if not path:
            return
        try:
            from .backup import MAX_BACKUP_SIZE
            blob = platform_compat.read_file_bounded(Path(path), MAX_BACKUP_SIZE)
        except (OSError, ValueError) as error:
            self.error(str(error))
            return
        password = self.backup_password()
        if password is None:
            return
        answer = QMessageBox.question(
            self,
            self.t('backup.restore_title'),
            self.t('backup.restore_confirm'),
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        encoded = base64.b64encode(blob).decode('ascii')
        self.backup_running = True
        self.import_backup_button.setEnabled(False)
        self.export_backup_button.setEnabled(False)

        def restored(state):
            self.backup_running = False
            state['busy'] = ''
            self.import_backup_button.setEnabled(True)
            self.export_backup_button.setEnabled(True)
            self.loaded = False
            self.preferences_dirty = False
            self.render(state)
            self.banner.setText(self.t('backup.restored'))

        def failed(message):
            self.backup_running = False
            self.import_backup_button.setEnabled(True)
            self.export_backup_button.setEnabled(True)
            self.error(message)

        self.task(lambda: rpc({'op': 'backup_import', 'encrypted': encoded, 'passphrase': password}), restored, failed)

    def copy_diagnostics(self):
        state = self.state
        report = {
            'app': 'zhub',
            'platform': state.get('platform', platform_compat.PLATFORM_NAME),
            'api_version': state.get('api_version'),
            'mode': state.get('mode'),
            'zapret_active': state.get('zapret_active'),
            'external_vpn': state.get('external_vpn'),
            'strategy': self.current_strategy.text(),
            'checked_at': state.get('checked_at'),
            'check_interval_minutes': state.get('check_interval_minutes', 60),
            'services': state.get('results', {}),
            'scan': state.get('scan', {}),
        }
        QApplication.clipboard().setText(json.dumps(report, ensure_ascii=False, indent=2))
        self.banner.setText(self.t('history.copy_done'))

    def power_clicked(self):
        if self.mode == 'zapret':
            self.toggle_zapret()
        elif self.state.get('mode') == 'vpn':
            self.call('mode', mode='off')
        elif self.home_servers.currentData():
            self.call('vpn', id=self.home_servers.currentData())
        else:
            self.nav.setCurrentRow(3)

    def fill(self, table, rows, ids=None):
        selected = table.item(table.currentRow(), 0).data(Qt.UserRole) if table.currentRow() >= 0 and table.item(table.currentRow(), 0) else None
        table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, text in enumerate(row):
                table.setItem(i, j, QTableWidgetItem(str(text)))
            if ids:
                table.item(i, 0).setData(Qt.UserRole, ids[i])
                if ids[i] == selected:
                    table.selectRow(i)

    def _format_endpoint_tooltip(self, points: list[dict]) -> str:
        lines: list[str] = []
        for p in points:
            url = p.get('url', 'Endpoint')
            code = p.get('code', '—')
            parts = [f'{url}: HTTP {code}']
            reason = p.get('reason')
            if reason:
                parts.append(self.t(f'reason.{reason}'))
            if p.get('ms') is not None:
                parts.append(self.t('app.ms_fixed', ms=float(p['ms'])))
            timings = []
            for label, field in (('DNS', 'dns_ms'), ('TCP', 'connect_ms'), ('TLS', 'tls_ms'), ('TTFB', 'ttfb_ms')):
                if p.get(field) is not None:
                    timings.append(f"{label} {float(p[field]):.0f}")
            if timings:
                parts.append('(' + ', '.join(timings) + ' ms)')
            if p.get('speed_kbps') is not None:
                parts.append(f"{float(p['speed_kbps']):.1f} KB/s")
            lines.append(' · '.join(parts))
        return '\n'.join(lines)

    def render(self, s):
        self.state = s
        self.connection.setText(self.t('app.conn.connected') if s.get('installed') else self.t('app.conn.viewer'))
        if not self.loaded:
            self.select_mode('vpn' if s.get('mode') == 'vpn' else 'zapret')

        api = s.get('api_version', 0)
        if api < 6:
            message = self.t('home.banner.update_api6')
        elif api < 7:
            message = self.t('home.banner.update_api7')
        elif s.get('busy'):
            message = s['busy']
        elif s.get('external_vpn'):
            message = self.t('home.banner.external_vpn')
        elif s.get('mode') == 'zapret' and not s.get('zapret_active'):
            message = self.t('home.banner.zapret_stopped')
        elif s.get('mode') == 'zapret' and any(
            point.get('url') == 'YouTube video CDN' and not point.get('ok')
            for point in s.get('results', {}).get('youtube', [])
        ):
            message = self.t('home.banner.youtube_video_fail')
        elif s.get('mode') == 'off':
            message = self.t('home.banner.off')
        else:
            message = self.t('home.banner.ready')
        self.banner.setText(message)

        if not self.preferences_dirty:
            self.favorites = set(s.get('favorites', []))
            self.detailed_mode.blockSignals(True)
            self.detailed_mode.setChecked(not s.get('simple_mode', True))
            self.detailed_mode.blockSignals(False)
            self.apply_view_mode()
            self.preferences_initialized = True
        self.update_controls()

        selected = self.home_servers.currentData()
        self.home_servers.blockSignals(True)
        self.home_servers.clear()
        for profile in s.get('profiles', []):
            self.home_servers.addItem(profile['name'], profile['id'])
        if not s.get('profiles'):
            self.home_servers.addItem(self.t('home.vpn_empty_server'), None)
        self.home_servers.setCurrentIndex(max(0, self.home_servers.findData(selected or s.get('active_profile'))))
        self.home_servers.blockSignals(False)

        scan = s.get('scan', {})
        scanning = bool(scan.get('running', False))
        interval_mins = int(s.get('check_interval_minutes', 60) or 60)
        interval_str = self._format_interval(interval_mins)
        auto_on = bool(s.get('auto', False))
        if not auto_on:
            auto_status = self.t('home.rail.auto_off')
            self.schedule_pill.setText(self.t('home.rail.schedule_off'))
        elif s.get('auto_strategy', True):
            auto_status = self.t('home.rail.auto_both', interval=interval_str)
            self.schedule_pill.setText(self.t('interval.every_short', interval=interval_str))
        else:
            auto_status = self.t('home.rail.auto_check_only', interval=interval_str)
            self.schedule_pill.setText(self.t('interval.every_short', interval=interval_str))
        self.auto_status.setText(auto_status)
        if auto_on:
            next_txt = (
                self.t('home.rail.next_check', time=time.strftime('%H:%M', time.localtime(s['next_check'])))
                if s.get('next_check')
                else self.t('home.rail.next_check_pending')
            )
        else:
            next_txt = self.t('home.rail.next_check_off')
        self.next_check.setText(next_txt)
        self.progress.setRange(0, max(1, scan.get('total', 1)))
        self.progress.setValue(scan.get('done', 0))
        self.progress.setVisible(scanning)
        if scanning:
            self.scan_label.setText(self.t('home.rail.scan_progress', done=scan.get('done', 0), total=scan.get('total', 0), current=scan.get('current', '')))
        else:
            self.scan_label.setText(self.t('home.rail.scan_manual') if not s.get('auto_strategy', True) else self.t('home.rail.scan_auto'))
        self.cancel_button.setVisible(scanning)
        can_scan = api >= 2 and not self.inflight and not s.get('busy') and s.get('mode') == 'zapret' and s.get('zapret_active')
        self.scan_button.setEnabled(bool(can_scan))
        self.quick_scan_button.setEnabled(bool(can_scan))
        self.check_button.setEnabled(bool(s.get('installed')) and not self.inflight and not s.get('busy'))
        self.current_strategy.setText(
            next((x['name'] for x in s.get('strategies', []) if x['id'] == s.get('strategy')), self.t('home.rail.strategy_unknown'))
        )
        self.last_check.setText(
            self.t('home.rail.last_check', time=time.strftime('%d.%m %H:%M', time.localtime(s['checked_at'])))
            if s.get('checked_at')
            else self.t('home.rail.never_checked')
        )

        if not self.loaded:
            self.auto.setChecked(s.get('auto', True))
            self._sync_interval_enabled(self.auto.isChecked())
            self._set_interval_minutes(interval_mins)
            self.auto_strategy.setChecked(s.get('auto_strategy', True))
            self.notify_failures.setChecked(s.get('notifications', True))
            self.services.blockSignals(True)
            self.services.setRowCount(len(s.get('catalog', [])))
            for i, c in enumerate(s.get('catalog', [])):
                item = QTableWidgetItem()
                item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable)
                item.setCheckState(Qt.Checked if c['id'] in s.get('services', []) else Qt.Unchecked)
                self.services.setItem(i, 0, item)
                favorite = QTableWidgetItem()
                favorite.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable)
                favorite.setCheckState(Qt.Checked if c['id'] in s.get('favorite_services', []) else Qt.Unchecked)
                self.services.setItem(i, 1, favorite)
                name_item = QTableWidgetItem(c['name'])
                name_item.setData(Qt.UserRole, c['id'])
                self.services.setItem(i, 2, name_item)
                self.services.setItem(i, 3, QTableWidgetItem(str(len(c['checks']))))
            self.services.blockSignals(False)
            self.populate_apps(s.get('rules', []))
            self.default_route.setCurrentIndex(0 if s.get('default_route', 'vpn') == 'vpn' else 1)
            self.loaded = bool(s.get('installed'))

        self.services.blockSignals(True)
        for i, c in enumerate(s.get('catalog', [])):
            points = s.get('results', {}).get(c['id'], [])
            passed = sum(bool(p.get('ok')) for p in points)
            text = (
                self.t('services.untested')
                if not points
                else self.t('services.available_ratio', passed=passed, total=len(points))
            )
            res_item = QTableWidgetItem(text)
            if not points:
                res_item.setIcon(_dot_icon(self.palette.text_muted, 8))
            elif passed == len(points):
                res_item.setIcon(_dot_icon(self.palette.ok, 8))
            elif passed > 0:
                res_item.setIcon(_dot_icon(self.palette.warn, 8))
            else:
                res_item.setIcon(_dot_icon(self.palette.danger, 8))
            res_item.setToolTip(self._format_endpoint_tooltip(points))
            self.services.setItem(i, 4, res_item)
        self.services.blockSignals(False)
        self.filter_services()

        # Update Home live telemetry strip (real state data only)
        if hasattr(self, 'metric_strategy_val'):
            strat_name = self.current_strategy.text() or '—'
            self.metric_strategy_val.setText(strat_name if len(strat_name) <= 22 else strat_name[:21] + '…')
            monitored_ids = set(s.get('services', []))
            all_points = [p for sid in monitored_ids for p in s.get('results', {}).get(sid, [])]
            if all_points:
                ok_services = sum(
                    bool(s.get('results', {}).get(sid)) and all(bool(p.get('ok')) for p in s.get('results', {}).get(sid, []))
                    for sid in monitored_ids
                )
                self.metric_health_val.setText(f'{ok_services} / {len(monitored_ids)}')
                latencies = [float(p['ms']) for p in all_points if p.get('ok') and p.get('ms') is not None]
                self.metric_latency_val.setText(
                    self.t('app.ms_fixed', ms=statistics.median(latencies)) if latencies else '—'
                )
            else:
                self.metric_health_val.setText('—')
                self.metric_latency_val.setText('—')

        ratings = s.get('ratings', {})
        rows = []
        for item in s.get('strategies', []):
            r = ratings.get(item['id'], {})
            display_name = item['name'] + (f" [{self.t('strategies.badge_custom')}]" if item.get('custom') else '')
            status_text = (
                self.t('strategies.status.active')
                if item['id'] == s.get('strategy')
                else (
                    self.t('strategies.status.error')
                    if r.get('error')
                    else (self.t('strategies.status.tested') if r.get('time') else self.t('strategies.status.untested'))
                )
            )
            rows.append((
                display_name,
                f"{r.get('passed', '—')} / {r.get('total', '—')}",
                self.t('app.ms_fixed', ms=r['ms']) if r.get('ms') is not None else '—',
                status_text,
            ))
        self.fill(self.presets, rows, [x['id'] for x in s.get('strategies', [])])
        self.filter_strategies()
        self.update_favorite_button()
        self._populate_zapret_templates()

        pings = s.get('vpn_pings', {})
        vpn_rows = []
        for profile in s.get('profiles', []):
            result = pings.get(profile['id'])
            if result and result.get('ok') and result.get('under_1ms'):
                ping_text = self.t('app.ms_under_1')
            elif result and result.get('ok') and result.get('ms') is not None:
                ping_text = self.t('app.ms_value', ms=result['ms'])
            elif result and result.get('ok'):
                ping_text = self.t('vpn.ping.ok')
            elif result:
                ping_text = self.t('vpn.ping.fail')
            else:
                ping_text = self.t('vpn.ping.untested')
            vpn_rows.append((
                profile['name'],
                profile['kind'],
                self.t('vpn.state.connected') if s.get('mode') == 'vpn' and profile['id'] == s.get('active_profile') else self.t('vpn.state.ready'),
                ping_text,
            ))
        self.fill(self.vpns, vpn_rows, [x['id'] for x in s.get('profiles', [])])
        for row, profile in enumerate(s.get('profiles', [])):
            result = pings.get(profile['id'])
            self.vpns.item(row, 3).setToolTip(result.get('detail', '') if result else self.t('vpn.ping.tip'))

        history = s.get('history', [])
        self.history.setRowCount(len(history))
        for i, entry in enumerate(history):
            comparison = entry.get('comparison', {})
            before = comparison.get('before', {})
            after = comparison.get('after', {})
            values = [
                time.strftime('%d.%m %H:%M', time.localtime(entry.get('time', 0))),
                entry.get('message', ''),
                self.format_comparison_side(before) if before else '—',
                self.format_comparison_side(after) if after else '—',
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setData(Qt.UserRole, entry)
                self.history.setItem(i, column, item)
        self.history_detail.setText(self.t('history.select_hint'))
        self.update_favorite_services()
        self.notify_transitions(s)
        self._update_zapret_status_note()
        self._update_runtime_info()

    def populate_apps(self, rules):
        mapping = {r['process']: r['route'] for r in rules}
        self.app_rows = list(self.apps)
        known = {target for x in self.apps for target in x.get('targets', [x['process']])}
        for process in mapping:
            if process not in known:
                self.app_rows.append({
                    'name': Path(process).name + self.t('apps.saved_suffix'),
                    'process': process,
                    'icon': 'application-x-executable',
                    'reason': '',
                })
        self.apps_table.setRowCount(len(self.app_rows))
        for i, a in enumerate(self.app_rows):
            item = QTableWidgetItem(a['name'])
            icon_val = a.get('icon') or ''
            icon = QIcon(icon_val) if (icon_val and (os.path.isabs(icon_val) or icon_val.startswith('/'))) else QIcon.fromTheme(icon_val)
            item.setIcon(icon)
            item.setToolTip(a['reason'] or a['process'])
            self.apps_table.setItem(i, 0, item)
            combo = QComboBox()
            combo.addItems([self.t('apps.route.inherit'), self.t('apps.route.vpn'), self.t('apps.route.direct')])
            combo.setCurrentIndex({'vpn': 1, 'direct': 2}.get(mapping.get(a['process']), 0))
            combo.setEnabled(bool(a['process']))
            combo.setToolTip(a['reason'])
            if not a['process']:
                combo.clear()
                combo.addItem(self.t('apps.route.unknown'))
            self.apps_table.setCellWidget(i, 1, combo)
        self.filter_apps(self.search.text())

    def filter_apps(self, text):
        for i, a in enumerate(self.app_rows):
            self.apps_table.setRowHidden(i, text.casefold() not in a['name'].casefold())

    def filter_services(self, *_):
        query = self.services_search.text().casefold()
        status_filter = self.service_filter.currentIndex()
        available = failed = untested = visible = 0
        cat = self.state.get('catalog', [])
        results = self.state.get('results', {})
        for row in range(self.services.rowCount()):
            name_item = self.services.item(row, 2)
            if not name_item:
                continue
            service_id = name_item.data(Qt.UserRole)
            points = results.get(service_id, [])
            status = 'untested' if not points else ('available' if all(p.get('ok', False) for p in points) else 'failed')
            if status == 'available':
                available += 1
            elif status == 'failed':
                failed += 1
            else:
                untested += 1
            matches_query = query in name_item.text().casefold()
            matches_status = (
                status_filter == 0
                or (status_filter == 1 and status == 'failed')
                or (status_filter == 2 and status == 'untested')
            )
            hidden = not (matches_query and matches_status)
            self.services.setRowHidden(row, hidden)
            if not hidden:
                visible += 1
        self.service_summary.setText(
            self.t('services.summary', visible=visible, total=len(cat), available=available, failed=failed, untested=untested)
        )

    def filter_strategies(self, *_):
        if not hasattr(self, 'presets'):
            return
        query = self.strategy_search.text().casefold()
        for row in range(self.presets.rowCount()):
            item = self.presets.item(row, 0)
            strategy_id = item.data(Qt.UserRole) if item else None
            matches_query = bool(item) and query in item.text().casefold()
            matches_favorite = self.favorite_filter.currentIndex() == 0 or strategy_id in self.favorites
            self.presets.setRowHidden(row, not (matches_query and matches_favorite))

    def reload_apps(self):
        rules = self.collect_rules()
        self.apps = installed_apps()
        self.populate_apps(rules)

    def collect_rules(self):
        routes = {}
        for i, a in enumerate(self.app_rows):
            index = self.apps_table.cellWidget(i, 1).currentIndex()
            if not a['process'] or not index:
                continue
            route = 'vpn' if index == 1 else 'direct'
            for target in a.get('targets', [a['process']]):
                previous = routes.get(target)
                if previous and previous != route:
                    raise ValueError(self.t('err.shared_process', name=Path(target).name))
                routes[target] = route
        for process in routes:
            if not platform_compat.is_abs_process_path(process) and ('/' in process or '\\' in process):
                raise ValueError(self.t('err.process_path', process=process))
        return [{'process': process, 'route': route} for process, route in sorted(routes.items())]

    def save_rules(self):
        try:
            self.call('rules', rules=self.collect_rules(), default_route='vpn' if self.default_route.currentIndex() == 0 else 'direct')
        except ValueError as e:
            self.error(str(e))

    def save_services(self):
        api = self.state.get('api_version', 0)
        if api < 7:
            self.error(self.t('err.api7_settings'))
            return
        monitored = [c['id'] for i, c in enumerate(self.state['catalog']) if self.services.item(i, 0).checkState() == Qt.Checked]
        favorite = [c['id'] for i, c in enumerate(self.state['catalog']) if self.services.item(i, 1).checkState() == Qt.Checked]
        if not monitored:
            self.error(self.t('err.need_one_service'))
            return
        payload = {
            'auto': self.auto.isChecked(),
            'auto_strategy': self.auto_strategy.isChecked(),
            'services': monitored,
            'favorite_services': favorite,
            'notifications': self.notify_failures.isChecked(),
        }
        if api >= 8:
            payload['check_interval_minutes'] = int(self.interval_minutes.value())
        self.call('settings', **payload)

    def selected(self, table):
        if table.currentRow() < 0 or table.isRowHidden(table.currentRow()):
            raise ValueError(self.t('err.select_visible'))
        return table.item(table.currentRow(), 0).data(Qt.UserRole)

    def select_strategy(self):
        try:
            self.call('failover', id=self.selected(self.presets))
        except ValueError as e:
            self.error(str(e))

    def connect_vpn(self):
        try:
            self.call('vpn', id=self.selected(self.vpns))
        except ValueError as e:
            self.error(str(e))

    def ping_vpn(self):
        try:
            self.call('ping_vpn', id=self.selected(self.vpns))
        except ValueError as e:
            self.error(str(e))

    def delete_vpn(self):
        try:
            self.call('delete_vpn', id=self.selected(self.vpns))
        except ValueError as e:
            self.error(str(e))

    def add_link(self):
        value = self.link.text().strip()
        if value.startswith('https://'):
            self.fetch_subscription(value)
        elif value.startswith(('vless://', 'vmess://', 'trojan://', 'ss://', 'hysteria2://')) and '\n' not in value:
            self.call('import', text=value)
        else:
            self.error(self.t('err.bad_link'))

    def fetch_subscription(self, url):
        err_http = self.t('err.sub_http')
        err_large = self.t('err.sub_large')
        err_failed = self.t('err.sub_failed')

        class HTTPSOnly(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if not newurl.startswith('https://'):
                    raise ValueError(err_http)
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        def fetch():
            with urllib.request.build_opener(HTTPSOnly()).open(url, timeout=20) as r:
                data = r.read(1_000_001)
            if len(data) > 1_000_000:
                raise ValueError(err_large)
            return data.decode()

        self.task(fetch, lambda text: self.call('import', text=text), lambda _: self.error(err_failed))

    def closeEvent(self, event):
        if self.tray.isSystemTrayAvailable():
            event.ignore()
            self.hide()
        elif self.tasks:
            event.ignore()

    def quit_ui(self):
        if self.inflight:
            self.error(self.t('err.busy'))
            return
        self.timer.stop()
        for t in self.tasks:
            t.wait(5500)
        if any(t.isRunning() for t in self.tasks):
            self.timer.start(5000)
            return
        QApplication.quit()


def _cli_arg(argv: list[str], flag: str) -> str | None:
    if flag in argv:
        idx = argv.index(flag)
        if idx + 1 < len(argv):
            return argv[idx + 1]
    return None


def main():
    app = QApplication(sys.argv)
    if hasattr(app, 'setStyle'):
        app.setStyle('Fusion')
    app.setApplicationName('zhub')
    app.setDesktopFileName('zapret-hub')
    app.setStyleSheet(STYLE)

    theme_override = _cli_arg(sys.argv, '--theme')
    lang_override = _cli_arg(sys.argv, '--lang')
    page_raw = _cli_arg(sys.argv, '--page')
    initial_page = int(page_raw) if (page_raw is not None and page_raw.isdigit()) else None

    if theme_override or lang_override or initial_page is not None:
        window = Window(theme_override=theme_override, lang_override=lang_override, initial_page=initial_page)
    else:
        window = Window()
    window.show()

    screenshot_path = _cli_arg(sys.argv, '--screenshot')
    if screenshot_path:
        def capture():
            if window.tasks:
                QTimer.singleShot(100, capture)
                return
            if initial_page is not None:
                window.nav.setCurrentRow(initial_page)
            window.timer.stop()
            QApplication.processEvents()
            window.grab().save(screenshot_path)
            app.quit()

        QTimer.singleShot(900, capture)
    sys.exit(app.exec())


if __name__ == '__main__':
    main()

"""Lightweight snow and rain effects for the desktop interface."""
import math
import random

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QColor, QCursor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget


WEATHER_MODES = ('off', 'snow', 'rain')
SNOW_SEGMENT_WIDTH = 8.0
MAX_SNOW_DEPTH = 8.0
SNOW_SOFT_LIMIT = 5.4


class WeatherSimulation:
    """Small deterministic-friendly particle model used by the overlay."""

    def __init__(self, seed=None):
        self.mode = 'off'
        self.particles = []
        self.surface_layers = {}
        self._visible_surface_keys = set()
        self._active_surfaces = []
        self._spawn_credit = 0.0
        self._rng = random.Random(seed)
        self._elapsed = 0.0

    def set_mode(self, mode):
        if mode not in WEATHER_MODES:
            raise ValueError(f'Unsupported weather mode: {mode}')
        if mode == self.mode:
            return
        self.mode = mode
        self.particles.clear()
        self.surface_layers.clear()
        self._visible_surface_keys.clear()
        self._active_surfaces.clear()
        self._spawn_credit = 0.0
        self._elapsed = 0.0

    def set_surfaces(self, surfaces):
        """Update visible surfaces from (key, x, y, width, height) tuples."""
        visible = set()
        for key, x, y, width, height in surfaces:
            if width <= 0 or height <= 0:
                continue
            visible.add(key)
            count = max(1, math.ceil(width / SNOW_SEGMENT_WIDTH))
            layer = self.surface_layers.get(key)
            if layer is None:
                heights = [0.0] * count
                spacing = self._rng.randint(10, 16)
                center = self._rng.randrange(count)
                while center < count:
                    radius = self._rng.uniform(2.0, 4.0)
                    peak = self._rng.uniform(3.2, 4.4)
                    for index in range(max(0, int(center - radius)), min(count, int(center + radius) + 1)):
                        depth = peak * (1 - abs(index - center) / (radius + 1))
                        if depth > 0.35:
                            heights[index] = max(heights[index], depth + self._rng.uniform(-0.12, 0.12))
                    center += spacing
            elif len(layer['heights']) == count:
                heights = layer['heights']
            else:
                old = layer['heights']
                if not old:
                    heights = [0.0] * count
                elif count == 1:
                    heights = [old[len(old) // 2]]
                else:
                    heights = [old[round(i * (len(old) - 1) / (count - 1))] for i in range(count)]
            self.surface_layers[key] = {
                'x': float(x), 'y': float(y), 'width': float(width),
                'height': float(height), 'heights': heights,
            }
        self._visible_surface_keys = visible
        self._active_surfaces = [
            self.surface_layers[key] | {'key': key}
            for key in visible if key in self.surface_layers
        ]

    def snow_depth(self, key):
        layer = self.surface_layers.get(key)
        return sum(layer['heights']) if layer else 0.0

    def deposit_snow(self, key, x, amount):
        layer = self.surface_layers.get(key)
        if not layer or x < layer['x'] or x >= layer['x'] + layer['width']:
            return False
        index = min(len(layer['heights']) - 1, int((x - layer['x']) / layer['width'] * len(layer['heights'])))
        amount = max(0.0, amount)
        deposits = [(index, 0.5)]
        if index > 0:
            deposits.append((index - 1, 0.25))
        if index + 1 < len(layer['heights']):
            deposits.append((index + 1, 0.25))
        weight_total = sum(weight for _, weight in deposits)
        for segment, weight in deposits:
            packed = layer['heights'][segment]
            room_factor = max(0.0, (SNOW_SOFT_LIMIT - packed) / SNOW_SOFT_LIMIT)
            depth = amount * weight / weight_total * room_factor
            layer['heights'][segment] = min(MAX_SNOW_DEPTH, layer['heights'][segment] + depth)
        return True

    def step(self, dt, width, height, cursor=None):
        if self.mode == 'off' or dt <= 0:
            return
        dt = min(float(dt), 0.1)
        self._elapsed += dt
        spawn_rate = 22.0 if self.mode == 'snow' else 48.0
        particle_kind = 'snow' if self.mode == 'snow' else 'rain'
        if len(self.particles) < 180:
            self._spawn_credit = min(4.0, self._spawn_credit + dt * spawn_rate)
            while self._spawn_credit >= 1.0 and len(self.particles) < 180:
                self._spawn_credit -= 1.0
                self.particles.append(self._new_particle(particle_kind, width))
        else:
            self._spawn_credit = min(self._spawn_credit, 1.0)

        active = self._active_surfaces
        survivors = []
        for particle in self.particles:
            kind = particle['kind']
            if kind == 'splash':
                particle['life'] -= dt
                particle['x'] += particle['vx'] * dt
                particle['y'] += particle['vy'] * dt
                particle['vy'] += 170.0 * dt
                if particle['life'] > 0:
                    survivors.append(particle)
                continue

            old_y = particle['y']
            if kind == 'snow':
                particle['vx'] += math.sin(self._elapsed * 1.3 + particle.get('phase', 0)) * 4.0 * dt
                particle['vx'] = max(-34.0, min(34.0, particle['vx']))
                particle['vy'] = min(150.0, particle['vy'] + 17.0 * dt)
            else:
                particle['vy'] = min(900.0, particle['vy'] + 95.0 * dt)
            particle['x'] += particle['vx'] * dt
            particle['y'] += particle['vy'] * dt

            impact = self._find_impact(particle, old_y, active)
            if impact:
                layer, hit_x, hit_y = impact
                if kind == 'snow':
                    self.deposit_snow(layer['key'], hit_x, 0.55 + particle['radius'] * 0.38)
                else:
                    for _ in range(2):
                        if len(survivors) + len(self.particles) < 220:
                            survivors.append({
                                'kind': 'splash', 'x': hit_x, 'y': hit_y,
                                'vx': self._rng.choice((-1, 1)) * self._rng.uniform(22.0, 70.0),
                                'vy': -self._rng.uniform(35.0, 80.0), 'radius': self._rng.uniform(1.0, 1.8),
                                'alpha': 165, 'life': self._rng.uniform(0.12, 0.24),
                            })
                continue
            if -20 <= particle['x'] <= width + 20 and particle['y'] <= height + 20:
                survivors.append(particle)

        self.particles = survivors
        if self.mode == 'snow' and cursor is not None:
            self._shed_snow(cursor, dt, active)

    def _new_particle(self, kind, width):
        if kind == 'snow':
            return {
                'kind': kind, 'x': self._rng.uniform(0, max(1, width)),
                'y': self._rng.uniform(-18, -2), 'vx': self._rng.uniform(-16, 16),
                'vy': self._rng.uniform(36, 86), 'radius': self._rng.uniform(1.2, 3.2),
                'alpha': self._rng.randint(135, 235), 'phase': self._rng.uniform(0, math.tau),
            }
        vy = self._rng.uniform(480, 720)
        return {
            'kind': kind, 'x': self._rng.uniform(0, max(1, width)),
            'y': self._rng.uniform(-36, -2), 'vx': vy * self._rng.uniform(0.45, 0.62),
            'vy': vy, 'radius': self._rng.uniform(0.8, 1.4),
            'alpha': self._rng.randint(115, 205),
        }

    @staticmethod
    def _find_impact(particle, old_y, surfaces):
        kind = particle['kind']
        x = particle['x']
        candidates = []
        for layer in surfaces:
            if layer['x'] <= x < layer['x'] + layer['width']:
                top = layer['y']
                if kind == 'snow':
                    index = min(len(layer['heights']) - 1,
                                int((x - layer['x']) / layer['width'] * len(layer['heights'])))
                    top -= layer['heights'][index]
                if old_y <= top <= particle['y']:
                    candidates.append((top, layer))
        if not candidates:
            return None
        top, layer = min(candidates, key=lambda item: item[0])
        return layer, x, top

    def _shed_snow(self, cursor, dt, surfaces):
        cursor_x, cursor_y = cursor
        shed_per_segment = max(0.25, dt * 24.0)
        emitted = 0
        for layer in surfaces:
            count = len(layer['heights'])
            if not layer['x'] <= cursor_x < layer['x'] + layer['width']:
                continue
            center_index = int((cursor_x - layer['x']) / layer['width'] * count)
            start = max(0, center_index - 2)
            stop = min(count, center_index + 3)
            for index in range(start, stop):
                depth = layer['heights'][index]
                if depth <= 0 or emitted >= 2:
                    continue
                center_x = layer['x'] + (index + 0.5) * layer['width'] / count
                pile_top = layer['y'] - depth
                if abs(cursor_x - center_x) > 13 or not (pile_top - 5 <= cursor_y <= layer['y'] + 14):
                    continue
                shed = min(depth, shed_per_segment)
                layer['heights'][index] -= shed
                away = -1 if cursor_x > center_x else 1
                if abs(cursor_x - center_x) < 1.0:
                    away = self._rng.choice((-1, 1))
                lower_neighbors = [
                    neighbor for neighbor in (index + away, index - away)
                    if 0 <= neighbor < count
                    and layer['heights'][neighbor] < layer['heights'][index] - 0.05
                ]
                moved = 0.0
                if lower_neighbors:
                    target = min(lower_neighbors, key=lambda neighbor: layer['heights'][neighbor])
                    room = MAX_SNOW_DEPTH - layer['heights'][target]
                    moved = min(shed * 0.72, max(0.0, room))
                    layer['heights'][target] += moved
                falling = shed - moved
                if falling > 0.04:
                    self.particles.append({
                        'kind': 'snow', 'x': center_x, 'y': pile_top,
                        'vx': away * self._rng.uniform(45, 105), 'vy': self._rng.uniform(36, 92),
                        'radius': self._rng.uniform(1.3, 2.6), 'alpha': self._rng.randint(175, 245),
                        'phase': self._rng.uniform(0, math.tau),
                    })
                emitted += 1


class WeatherLayer(QWidget):
    """Transparent, input-pass-through layer placed above the app's central UI."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('weatherLayer')
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WA_NoSystemBackground, True)
        self.setAutoFillBackground(False)
        self.setStyleSheet('background-color: transparent;')
        self.simulation = WeatherSimulation()
        self.mode = 'off'
        self._visible_keys = []
        self._last_tick = None
        self._surfaces_dirty = True
        self.timer = QTimer(self)
        self.timer.setInterval(16)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.timeout.connect(self._advance)
        self.hide()

    def set_mode(self, mode):
        if mode not in WEATHER_MODES:
            raise ValueError(f'Unsupported weather mode: {mode}')
        if mode == self.mode:
            return
        self.mode = mode
        self.simulation.set_mode(mode)
        self._last_tick = None
        self._surfaces_dirty = True
        if mode == 'off':
            self.hide()
            self.timer.stop()
        else:
            self.show()
            self.raise_()
            self._sync_timer()
        self.update()

    def refresh_surfaces(self):
        self._surfaces_dirty = True

    def _sync_timer(self):
        if self.mode != 'off' and self.isVisible():
            if not self.timer.isActive():
                self._last_tick = None
                self.timer.start()
        else:
            self.timer.stop()

    def showEvent(self, event):
        super().showEvent(event)
        self._sync_timer()

    def hideEvent(self, event):
        self.timer.stop()
        self._last_tick = None
        super().hideEvent(event)

    def _collect_surfaces(self):
        root = self.parentWidget()
        if root is None:
            return []
        surfaces = []
        for widget in root.findChildren(QWidget):
            if not widget.property('weatherSurface') or not widget.isVisible():
                continue
            top_left = widget.mapTo(self, QPoint(0, 0))
            rect = widget.rect()
            key = widget.objectName() or f'surface-{id(widget)}'
            surfaces.append((key, top_left.x(), top_left.y(), rect.width(), rect.height()))
        return surfaces

    def _advance(self):
        if self.mode == 'off' or not self.isVisible():
            self.timer.stop()
            return
        root = self.parentWidget()
        if root is None:
            return
        if self.geometry() != root.rect():
            self.setGeometry(root.rect())
            self._surfaces_dirty = True
        if self._surfaces_dirty:
            surfaces = self._collect_surfaces()
            self._visible_keys = [surface[0] for surface in surfaces]
            self.simulation.set_surfaces(surfaces)
            self._surfaces_dirty = False
        now = self._clock()
        if self._last_tick is None:
            dt = self.timer.interval() / 1000.0
        else:
            dt = max(0.001, min(0.1, now - self._last_tick))
        self._last_tick = now
        if self.mode == 'snow':
            cursor = self.mapFromGlobal(QCursor.pos())
            cursor_position = (cursor.x(), cursor.y())
        else:
            cursor_position = None
        self.simulation.step(dt, self.width(), self.height(), cursor_position)
        self.update()

    @staticmethod
    def _clock():
        from time import monotonic
        return monotonic()

    def paintEvent(self, event):
        if self.mode == 'off':
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        active = set(self._visible_keys)
        if self.mode == 'snow':
            self._paint_snow(painter, active)
        else:
            self._paint_rain(painter)
        painter.end()

    def _paint_snow(self, painter, active):
        painter.setPen(Qt.NoPen)
        for key, layer in self.simulation.surface_layers.items():
            if key not in active or not any(layer['heights']):
                continue
            count = len(layer['heights'])
            smooth = [
                (layer['heights'][max(0, i - 1)] + 2 * depth + layer['heights'][min(count - 1, i + 1)]) / 4
                for i, depth in enumerate(layer['heights'])
            ]
            path = QPainterPath()
            path.moveTo(layer['x'], layer['y'])
            contour = QPainterPath()
            contour_open = False
            for index, depth in enumerate(smooth):
                x = layer['x'] + index * layer['width'] / count
                path.lineTo(x, layer['y'] - depth)
                path.lineTo(layer['x'] + (index + 1) * layer['width'] / count, layer['y'] - depth)
                if depth > 0.08:
                    if not contour_open:
                        contour.moveTo(x, layer['y'] - depth)
                        contour_open = True
                    contour.lineTo(layer['x'] + (index + 1) * layer['width'] / count, layer['y'] - depth)
                else:
                    contour_open = False
            path.lineTo(layer['x'] + layer['width'], layer['y'])
            path.closeSubpath()
            painter.fillPath(path, QColor(230, 241, 255, 205))
            painter.setPen(QPen(QColor(255, 255, 255, 235), 0.8))
            painter.drawPath(contour)
            painter.setPen(Qt.NoPen)
        for particle in self.simulation.particles:
            if particle['kind'] != 'snow':
                continue
            color = QColor(245, 249, 255, particle['alpha'])
            painter.setBrush(color)
            painter.drawEllipse(particle['x'] - particle['radius'], particle['y'] - particle['radius'],
                                particle['radius'] * 2, particle['radius'] * 2)

    def _paint_rain(self, painter):
        rain_strokes = [QPainterPath(), QPainterPath(), QPainterPath()]
        splash_strokes = QPainterPath()
        for particle in self.simulation.particles:
            if particle['kind'] == 'rain':
                length = min(16.0, particle['vy'] * 0.022)
                slant = length * particle['vx'] / max(1.0, particle['vy'])
                shade = 0 if particle['alpha'] < 150 else (1 if particle['alpha'] < 190 else 2)
                rain_strokes[shade].moveTo(particle['x'] - slant, particle['y'] - length)
                rain_strokes[shade].lineTo(particle['x'], particle['y'])
            elif particle['kind'] == 'splash':
                splash_strokes.moveTo(particle['x'], particle['y'])
                splash_strokes.lineTo(particle['x'] + particle['vx'] * 0.045,
                                      particle['y'] + particle['vy'] * 0.025)
        for path, alpha in zip(rain_strokes, (115, 165, 215)):
            painter.setPen(QPen(QColor(180, 212, 255, alpha), 1.25))
            painter.drawPath(path)
        painter.setPen(QPen(QColor(205, 227, 255, 160), 1.1))
        painter.drawPath(splash_strokes)

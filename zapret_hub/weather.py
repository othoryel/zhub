"""Lightweight snow and rain effects for the desktop interface."""
import math
import random

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QBrush, QColor, QCursor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget


WEATHER_MODES = ('off', 'snow', 'rain')
SNOW_SEGMENT_WIDTH = 4.0
MAX_SNOW_DEPTH = 15.0
SNOW_SOFT_LIMIT = 12.0
MAX_WEATHER_PARTICLES = 220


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
        self._last_cursor = None
        self._touching_snow = set()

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
        self._last_cursor = None
        self._touching_snow.clear()

    def set_surfaces(self, surfaces):
        """Update surfaces from (key, x, y, width, height[, corner_radius]) tuples."""
        visible = set()
        for surface in surfaces:
            key, x, y, width, height = surface[:5]
            radius = float(surface[5]) if len(surface) > 5 else 0.0
            if width <= 0 or height <= 0:
                continue
            visible.add(key)
            count = max(1, math.ceil(width / SNOW_SEGMENT_WIDTH))
            layer = self.surface_layers.get(key)
            if layer is None:
                heights = [0.0] * count
                spacing = self._rng.randint(52, 70)
                center = min(count - 1, self._rng.randint(5, min(12, max(5, spacing - 1))))
                while center < count:
                    left_radius = self._rng.uniform(7.0, 12.0)
                    right_radius = self._rng.uniform(8.0, 14.0)
                    peak = self._rng.uniform(7.0, 10.5)
                    exponent = self._rng.uniform(0.72, 0.96)
                    skew = self._rng.uniform(-0.12, 0.12)
                    for index in range(max(0, int(center - left_radius)), min(count, int(center + right_radius) + 1)):
                        offset = index - center
                        mound_radius = left_radius if offset < 0 else right_radius
                        distance = abs(offset) / mound_radius
                        profile = (0.5 * (1 + math.cos(math.pi * distance))) ** exponent
                        depth = peak * profile * (1 + skew * offset / mound_radius)
                        if depth > 0.35:
                            heights[index] = max(heights[index], depth + self._rng.uniform(-0.2, 0.2) * profile)
                    center += self._rng.randint(52, 70)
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
            spill_credit = layer.get('spill_credit', {'left': 0.0, 'right': 0.0}) if layer else {
                'left': 0.0, 'right': 0.0,
            }
            ripple_phase = layer['ripple_phase'] if layer and 'ripple_phase' in layer else self._rng.uniform(0, math.tau)
            self.surface_layers[key] = {
                'x': float(x), 'y': float(y), 'width': float(width),
                'height': float(height), 'radius': max(0.0, radius),
                'heights': heights, 'spill_credit': spill_credit,
                'ripple_phase': ripple_phase,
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

    @staticmethod
    def surface_y(layer, x):
        """Return the top edge, including the widget's rounded top corners."""
        width = layer['width']
        radius = min(layer.get('radius', 0.0), width / 2, layer['height'] / 2)
        offset = max(0.0, min(width, x - layer['x']))
        if radius <= 0:
            return layer['y']
        if offset < radius:
            dx = radius - offset
        elif offset > width - radius:
            dx = offset - (width - radius)
        else:
            return layer['y']
        return layer['y'] + radius - math.sqrt(max(0.0, radius * radius - dx * dx))

    @staticmethod
    def wavy_snow_depth(layer, index):
        """Return the visible snow height at a segment, including its ripple."""
        phase = layer.get('ripple_phase', 0.0)
        depth = layer['heights'][index]
        amplitude = min(2.4, depth * 0.2)
        wave = (
            0.65 * math.sin(index * 0.34 + phase)
            + 0.35 * math.sin(index * 0.78 + phase * 1.7)
        )
        return max(0.0, min(MAX_SNOW_DEPTH, depth + amplitude * wave))

    @staticmethod
    def wavy_snow_profile(layer):
        """Add a shallow, persistent contour ripple even on packed snow."""
        return [
            WeatherSimulation.wavy_snow_depth(layer, index)
            for index in range(len(layer['heights']))
        ]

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
        snow_profiles = {
            layer['key']: self.wavy_snow_profile(layer)
            for layer in active
        } if self.mode == 'snow' else {}
        survivors = []
        for particle in self.particles:
            kind = particle['kind']
            if kind == 'snow_puff':
                particle['life'] -= dt
                if particle['life'] > 0:
                    particle['x'] += particle['vx'] * dt
                    particle['y'] += particle['vy'] * dt
                    particle['vx'] *= max(0.0, 1.0 - dt * 1.1)
                    particle['vy'] += 165.0 * dt
                    fraction = particle['life'] / max(0.01, particle['max_life'])
                    particle['alpha'] = int(particle['start_alpha'] * fraction)
                    survivors.append(particle)
                continue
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

            impact = self._find_impact(particle, old_y, active, snow_profiles)
            if impact:
                layer, hit_x, hit_y = impact
                if kind == 'snow':
                    amount = particle.get('snow_amount', 0.55 + particle['radius'] * 0.38)
                    self.deposit_snow(layer['key'], hit_x, amount)
                    if layer['key'] in snow_profiles:
                        snow_profiles[layer['key']] = self.wavy_snow_profile(layer)
                else:
                    for _ in range(2):
                        if len(survivors) + len(self.particles) < MAX_WEATHER_PARTICLES:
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
            self._move_snow_with_cursor(cursor, dt, active)
        elif cursor is None:
            self._last_cursor = None
            self._touching_snow.clear()
        if self.mode == 'snow':
            self._slide_snow_from_rounded_edges(dt, active)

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
    def _find_impact(particle, old_y, surfaces, snow_profiles=None):
        kind = particle['kind']
        x = particle['x']
        candidates = []
        for layer in surfaces:
            if layer['x'] <= x < layer['x'] + layer['width']:
                top = WeatherSimulation.surface_y(layer, x)
                if kind == 'snow':
                    index = min(len(layer['heights']) - 1,
                                int((x - layer['x']) / layer['width'] * len(layer['heights'])))
                    profile = (snow_profiles or {}).get(layer.get('key'))
                    depth = profile[index] if profile and index < len(profile) else layer['heights'][index]
                    top -= depth
                if old_y <= top <= particle['y']:
                    candidates.append((top, layer))
        if not candidates:
            return None
        top, layer = min(candidates, key=lambda item: item[0])
        return layer, x, top

    def _slide_snow_from_rounded_edges(self, dt, surfaces):
        """Move snow down curved corners and let it fall from exposed panel edges."""
        for layer in surfaces:
            heights = layer['heights']
            count = len(heights)
            if count < 2:
                continue
            width = layer['width']
            segment_width = width / count
            radius = min(layer.get('radius', 0.0), width / 2, layer['height'] / 2)
            edge_segments = min(count // 2, math.ceil(radius / segment_width)) if radius else 0
            base_y = [
                self.surface_y(layer, layer['x'] + (index + 0.5) * segment_width)
                for index in range(count)
            ]
            changes = [0.0] * count

            def slide_toward_edge(source, target):
                source_depth = heights[source] + changes[source]
                target_depth = heights[target] + changes[target]
                if source_depth <= 0:
                    return
                downhill = (base_y[target] - target_depth) - (base_y[source] - source_depth)
                if downhill <= 0.08:
                    return
                room = max(0.0, MAX_SNOW_DEPTH - target_depth)
                moved = min(source_depth, room, dt * min(12.0, 0.4 + downhill * 0.65))
                if moved <= 0:
                    return
                changes[source] -= moved
                changes[target] += moved

            for source in range(edge_segments, 0, -1):
                slide_toward_edge(source, source - 1)
            for source in range(count - edge_segments - 1, count - 1):
                slide_toward_edge(source, source + 1)

            for side, edge_index, outward in (
                ('left', 0, -1), ('right', count - 1, 1),
            ):
                edge_depth = max(0.0, heights[edge_index] + changes[edge_index])
                threshold = 0.0 if radius else 4.0
                excess = max(0.0, edge_depth - threshold)
                if excess <= 0:
                    continue
                rate = 0.75 + min(8.0, excess) * 0.08 if radius else excess * 0.24
                credit = min(0.72, layer['spill_credit'][side] + dt * rate)
                if credit < 0.72 or edge_depth < 0.35 or len(self.particles) >= 180:
                    layer['spill_credit'][side] = credit
                    continue
                amount = min(edge_depth, credit)
                if amount <= 0:
                    layer['spill_credit'][side] = credit
                    continue
                changes[edge_index] -= amount
                layer['spill_credit'][side] = max(0.0, credit - 0.72)
                x = layer['x'] - 0.5 if outward < 0 else layer['x'] + width + 0.5
                y = base_y[edge_index] - edge_depth + amount * 0.5
                self.particles.append({
                    'kind': 'snow', 'x': x, 'y': y,
                    'vx': outward * self._rng.uniform(24.0, 48.0),
                    'vy': self._rng.uniform(50.0, 95.0),
                    'radius': self._rng.uniform(1.4, 2.3),
                    'alpha': self._rng.randint(190, 245),
                    'phase': self._rng.uniform(0, math.tau),
                    'snow_amount': amount,
                })

            for index, change in enumerate(changes):
                heights[index] = max(0.0, min(MAX_SNOW_DEPTH, heights[index] + change))

    def _move_snow_with_cursor(self, cursor, dt, surfaces):
        cursor_x, cursor_y = cursor
        previous_cursor = self._last_cursor
        cursor_delta = cursor_x - previous_cursor[0] if previous_cursor else 0.0
        push_direction = (1 if cursor_delta > 0.5 else -1 if cursor_delta < -0.5 else 0)
        self._last_cursor = (cursor_x, cursor_y)
        move_per_segment = min(2.0, max(0.35, dt * 90.0))
        touched_snow = set()
        for layer in surfaces:
            count = len(layer['heights'])
            if not layer['x'] - 12 <= cursor_x < layer['x'] + layer['width'] + 12:
                continue
            center_index = int((cursor_x - layer['x']) / layer['width'] * count)
            start = max(0, center_index - 3)
            stop = min(count, center_index + 4)
            changes = [0.0] * count
            moved_segments = 0
            for index in range(start, stop):
                depth = layer['heights'][index]
                if depth <= 0 or moved_segments >= 3:
                    continue
                center_x = layer['x'] + (index + 0.5) * layer['width'] / count
                support_y = self.surface_y(layer, center_x)
                pile_top = support_y - depth
                if abs(cursor_x - center_x) > 15 or not (pile_top - 7 <= cursor_y <= support_y + 10):
                    continue
                contact_key = (layer.get('key', id(layer)), index)
                first_contact = contact_key not in self._touching_snow
                touched_snow.add(contact_key)
                if push_direction:
                    direction = push_direction
                else:
                    neighbors = [neighbor for neighbor in (index - 1, index + 1) if 0 <= neighbor < count]
                    lower = [neighbor for neighbor in neighbors if layer['heights'][neighbor] < depth - 0.04]
                    if lower:
                        direction = min(lower, key=lambda neighbor: layer['heights'][neighbor]) - index
                    elif neighbors:
                        direction = self._rng.choice(neighbors) - index
                    else:
                        direction = 0
                target = index + direction
                if not 0 <= target < count:
                    target = index - direction
                available = max(0.0, MAX_SNOW_DEPTH - layer['heights'][target] - changes[target]) if 0 <= target < count else 0.0
                budget = min(depth, move_per_segment)
                burst = budget * 0.6 if first_contact else 0.0
                if burst > 0 and not self._emit_snow_puff(center_x, pile_top, burst):
                    burst = 0.0
                transferred = min(budget - burst, available)
                removed = burst + transferred
                if removed <= 0:
                    continue
                changes[index] -= removed
                if transferred > 0:
                    changes[target] += transferred
                moved_segments += 1
            for index, change in enumerate(changes):
                layer['heights'][index] = max(0.0, min(MAX_SNOW_DEPTH, layer['heights'][index] + change))
        self._touching_snow = touched_snow

    def _emit_snow_puff(self, x, y, amount):
        if amount <= 0 or len(self.particles) >= MAX_WEATHER_PARTICLES:
            return False
        count = min(8, max(3, round(amount * 4)))
        emitted = 0
        for _ in range(count):
            if len(self.particles) >= MAX_WEATHER_PARTICLES:
                break
            angle = self._rng.uniform(0.0, math.tau)
            speed = self._rng.uniform(35.0, 115.0)
            life = self._rng.uniform(0.32, 0.68)
            alpha = self._rng.randint(190, 250)
            self.particles.append({
                'kind': 'snow_puff', 'x': x + self._rng.uniform(-2.0, 2.0),
                'y': y + self._rng.uniform(-1.5, 1.5),
                'vx': math.cos(angle) * speed,
                'vy': math.sin(angle) * speed - 24.0,
                'radius': self._rng.uniform(1.0, 2.0),
                'alpha': alpha, 'start_alpha': alpha,
                'life': life, 'max_life': life,
            })
            emitted += 1
        return emitted > 0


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
            radius = float(widget.property('weatherRadius') or 0.0)
            surfaces.append((key, top_left.x(), top_left.y(), rect.width(), rect.height(), radius))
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
            wavy = self.simulation.wavy_snow_profile(layer)
            smooth = [
                (wavy[max(0, i - 1)] + 2 * depth + wavy[min(count - 1, i + 1)]) / 4
                for i, depth in enumerate(wavy)
            ]
            left = layer['x']
            segment_width = layer['width'] / count
            sample_count = max(count * 2, math.ceil(layer['width']))
            path = QPainterPath()
            contour = QPainterPath()
            contour_open = False
            samples = []
            for sample in range(sample_count + 1):
                x = left + layer['width'] * sample / sample_count
                support_y = self.simulation.surface_y(layer, x)
                position = (x - left) / segment_width - 0.5
                if position < 0:
                    depth = smooth[0] * max(0.0, position + 0.5) * 2
                elif position > count - 1:
                    depth = smooth[-1] * max(0.0, count - 0.5 - position) * 2
                else:
                    index = int(position)
                    fraction = position - index
                    next_index = min(count - 1, index + 1)
                    depth = smooth[index] * (1 - fraction) + smooth[next_index] * fraction
                top_y = support_y - max(0.0, depth)
                samples.append((x, top_y, support_y, depth))
            path.moveTo(samples[0][0], samples[0][2])
            for x, top_y, _support_y, depth in samples:
                path.lineTo(x, top_y)
                if depth > 0.7:
                    if not contour_open:
                        contour.moveTo(x, top_y)
                        contour_open = True
                    else:
                        contour.lineTo(x, top_y)
                else:
                    contour_open = False
            for x, _top_y, support_y, _depth in reversed(samples):
                path.lineTo(x, support_y)
            path.closeSubpath()
            painter.save()
            painter.translate(0, 1.2)
            painter.fillPath(path, QColor(27, 20, 39, 125))
            painter.restore()
            gradient_top = layer['y'] - max(smooth) - 1
            gradient_bottom = layer['y'] + min(layer.get('radius', 0.0), layer['height'] / 2) + 1
            gradient = QLinearGradient(0, gradient_top, 0, gradient_bottom)
            gradient.setColorAt(0.0, QColor(249, 252, 255, 244))
            gradient.setColorAt(0.56, QColor(224, 235, 250, 238))
            gradient.setColorAt(1.0, QColor(189, 207, 233, 230))
            painter.fillPath(path, QBrush(gradient))
            painter.setPen(QPen(QColor(255, 255, 255, 185), 0.8))
            painter.drawPath(contour)
            painter.setPen(Qt.NoPen)
        for particle in self.simulation.particles:
            if particle['kind'] == 'snow_puff':
                alpha = particle['alpha']
                radius = particle['radius']
                painter.setPen(Qt.NoPen)
                painter.setBrush(QColor(205, 222, 249, alpha // 3))
                painter.drawEllipse(particle['x'] - radius * 1.8, particle['y'] - radius * 1.8,
                                    radius * 3.6, radius * 3.6)
                painter.setBrush(QColor(248, 251, 255, alpha))
                painter.drawEllipse(particle['x'] - radius, particle['y'] - radius,
                                    radius * 2, radius * 2)
                continue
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

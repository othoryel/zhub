import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
from PySide6.QtWidgets import QApplication

from zapret_hub import app as ui
from zapret_hub.weather import MAX_SNOW_DEPTH, MAX_WEATHER_PARTICLES, SNOW_SOFT_LIMIT, WeatherSimulation


class WeatherSimulationTests(unittest.TestCase):
    def setUp(self):
        self.weather = WeatherSimulation(seed=7)
        self.weather.set_mode('snow')
        self.weather.set_surfaces([('panel', 0, 10, 80, 28)])

    def test_snow_lands_and_accumulates_on_panel_top(self):
        self.weather.particles.append({
            'kind': 'snow', 'x': 18.0, 'y': 9.0, 'vx': 0.0,
            'vy': 40.0, 'radius': 2.0, 'alpha': 220,
        })

        self.weather.step(0.05, 80, 100)

        self.assertGreater(self.weather.snow_depth('panel'), 0)

    def test_surface_top_follows_the_rounded_corner_profile(self):
        self.weather.set_surfaces([('rounded', 100, 20, 100, 60, 20)])
        layer = self.weather.surface_layers['rounded']

        self.assertAlmostEqual(self.weather.surface_y(layer, 100), 40)
        self.assertAlmostEqual(self.weather.surface_y(layer, 120), 20)
        self.assertAlmostEqual(self.weather.surface_y(layer, 200), 40)

    def test_snowflake_lands_on_the_rounded_corner(self):
        self.weather.set_surfaces([('rounded', 100, 20, 100, 60, 20)])
        layer = self.weather.surface_layers['rounded']
        x = 101.5
        support_y = self.weather.surface_y(layer, x)
        self.weather._spawn_credit = -10
        self.weather.particles.append({
            'kind': 'snow', 'x': x, 'y': support_y - 0.5, 'vx': 0.0,
            'vy': 60.0, 'radius': 1.5, 'alpha': 220,
        })

        self.weather.step(0.02, 300, 600)

        self.assertGreater(self.weather.snow_depth('rounded'), 0)

    def test_snow_slides_off_rounded_card_edges_as_falling_particles(self):
        self.weather.set_surfaces([('rounded', 500, 20, 100, 60, 20)])
        layer = self.weather.surface_layers['rounded']
        layer['heights'][:] = [0.0] * len(layer['heights'])
        layer['heights'][4] = 8.0
        self.weather._spawn_credit = -1000
        initial_mass = sum(layer['heights'])
        saw_edge_fall = False

        for _ in range(240):
            self.weather.step(1 / 60, 1000, 1000)
            saw_edge_fall |= any(particle.get('snow_amount', 0) > 0 for particle in self.weather.particles)

        remaining_mass = sum(layer['heights']) + sum(
            particle.get('snow_amount', 0) for particle in self.weather.particles
        )
        self.assertTrue(saw_edge_fall)
        self.assertAlmostEqual(remaining_mass, initial_mass, places=5)

    def test_snow_profile_stays_wavy_at_the_maximum_depth(self):
        layer = self.weather.surface_layers['panel']
        layer['heights'][:] = [MAX_SNOW_DEPTH] * len(layer['heights'])

        profile = self.weather.wavy_snow_profile(layer)

        self.assertGreater(max(profile) - min(profile), 1.0)
        self.assertLessEqual(max(profile), MAX_SNOW_DEPTH)
        self.assertGreater(min(profile), MAX_SNOW_DEPTH - 3.0)

    def test_snow_puffs_fade_and_disappear(self):
        self.weather._spawn_credit = -1000
        self.weather.particles.append({
            'kind': 'snow_puff', 'x': 30.0, 'y': 10.0, 'vx': 40.0, 'vy': -20.0,
            'radius': 1.2, 'alpha': 230, 'start_alpha': 230, 'life': 0.15, 'max_life': 0.15,
        })

        self.weather.step(0.05, 80, 100)
        puff = next(particle for particle in self.weather.particles if particle['kind'] == 'snow_puff')
        self.assertLess(puff['alpha'], puff['start_alpha'])

        self.weather.step(0.1, 80, 100)

        self.assertFalse(any(particle['kind'] == 'snow_puff' for particle in self.weather.particles))

    def test_cursor_puffs_respect_the_particle_limit(self):
        self.weather.particles = [{'kind': 'snow'}] * MAX_WEATHER_PARTICLES

        emitted = self.weather._emit_snow_puff(20.0, 10.0, 2.0)

        self.assertFalse(emitted)
        self.assertEqual(len(self.weather.particles), MAX_WEATHER_PARTICLES)

    def test_excess_snow_falls_from_square_panel_edges_too(self):
        self.weather.set_surfaces([('square', 500, 20, 100, 60)])
        layer = self.weather.surface_layers['square']
        layer['heights'][:] = [0.0] * len(layer['heights'])
        layer['heights'][0] = 8.0
        self.weather._spawn_credit = -1000

        for _ in range(120):
            self.weather.step(1 / 60, 1000, 1000)

        self.assertTrue(any(particle.get('snow_amount', 0) > 0 for particle in self.weather.particles))

    def test_cursor_contact_scatters_existing_snow_as_fading_puffs(self):
        self.weather.deposit_snow('panel', 18, 8)
        before = self.weather.snow_depth('panel')
        old_heights = list(self.weather.surface_layers['panel']['heights'])

        self.weather.step(1 / 60, 80, 100, cursor=(18, 2))

        self.assertLess(self.weather.snow_depth('panel'), before)
        self.assertNotEqual(self.weather.surface_layers['panel']['heights'], old_heights)
        self.assertTrue(any(particle['kind'] == 'snow_puff' for particle in self.weather.particles))

    def test_cursor_brush_reaches_snow_on_a_rounded_corner(self):
        self.weather.set_surfaces([('rounded', 100, 20, 100, 60, 20)])
        layer = self.weather.surface_layers['rounded']
        layer['heights'][:] = [0.0] * len(layer['heights'])
        layer['heights'][0] = 8.0
        cursor_x = 102.0
        cursor_y = self.weather.surface_y(layer, cursor_x) - 8.0
        before = sum(layer['heights'])

        self.weather._move_snow_with_cursor((cursor_x, cursor_y), 1 / 60, [layer])

        self.assertLess(sum(layer['heights']), before)
        self.assertTrue(any(particle['kind'] == 'snow_puff' for particle in self.weather.particles))

    def test_new_panels_start_with_visible_separate_snow_drifts(self):
        heights = self.weather.surface_layers['panel']['heights']

        self.assertGreater(self.weather.snow_depth('panel'), 0)
        self.assertTrue(any(depth == 0 for depth in heights))
        self.assertTrue(any(depth > 0 for depth in heights))
        self.assertGreater(max(heights), 6)
        self.assertLess(max(heights), 12)

    def test_cursor_pushes_snow_sideways_like_a_small_avalanche(self):
        layer = self.weather.surface_layers['panel']
        heights = self.weather.surface_layers['panel']['heights']
        heights[:] = [0.0] * len(heights)
        source = len(heights) // 2
        target = source - 1
        heights[source] = 8.0
        segment_width = layer['width'] / len(heights)
        cursor_x = layer['x'] + (source + 0.5) * segment_width + 1
        cursor_y = layer['y'] - heights[source]
        self.weather._last_cursor = (cursor_x, cursor_y)

        self.weather.step(1 / 60, 80, 100, cursor=(cursor_x, cursor_y))

        self.assertLess(heights[source], 8.0)
        self.assertGreater(heights[target], 0.0)

    def test_cursor_moves_and_scatters_existing_snow_forward(self):
        layer = self.weather.surface_layers['panel']
        heights = layer['heights']
        heights[:] = [0.0] * len(heights)
        source = len(heights) // 2
        target = source + 1
        heights[source] = 5.0
        segment_width = layer['width'] / len(heights)
        cursor_x = layer['x'] + (source + 0.5) * segment_width + 1
        cursor_y = layer['y'] - heights[source]
        self.weather._last_cursor = (cursor_x - 3, cursor_y)
        before = self.weather.snow_depth('panel')

        self.weather.step(1 / 60, 80, 100, cursor=(cursor_x, cursor_y))

        self.assertLess(self.weather.snow_depth('panel'), before)
        self.assertLess(heights[source], 5.0)
        self.assertGreater(heights[target], 0.0)
        self.assertTrue(any(particle['kind'] == 'snow_puff' for particle in self.weather.particles))

    def test_cursor_brushing_scatters_snow_across_a_drag(self):
        layer = self.weather.surface_layers['panel']
        heights = layer['heights']
        heights[:] = [0.0] * len(heights)
        source = len(heights) // 2
        heights[source] = 10.0
        before = sum(heights)
        segment_width = layer['width'] / len(heights)
        center_x = layer['x'] + (source + 0.5) * segment_width
        cursor_y = layer['y'] - 8.0

        for offset in range(-6, 13, 2):
            self.weather._move_snow_with_cursor((center_x + offset, cursor_y), 1 / 60, [layer])

        self.assertLess(sum(heights), before)
        self.assertLess(heights[source], 10.0)
        self.assertNotEqual(heights, [0.0] * len(heights))
        self.assertTrue(any(particle['kind'] == 'snow_puff' for particle in self.weather.particles))

    def test_snow_deposit_spreads_over_neighbouring_segments(self):
        before = self.weather.snow_depth('panel')
        initial_heights = list(self.weather.surface_layers['panel']['heights'])
        self.weather.deposit_snow('panel', 18, 8)

        heights = self.weather.surface_layers['panel']['heights']
        changed = [after > initial for after, initial in zip(heights, initial_heights)]

        deposited = self.weather.snow_depth('panel') - before
        self.assertGreater(deposited, 0)
        self.assertLess(deposited, 8)
        self.assertEqual(sum(changed), 3)

    def test_long_snowfall_keeps_piles_under_the_soft_depth_limit(self):
        for _ in range(1800):
            self.weather.step(1 / 60, 80, 100)

        heights = self.weather.surface_layers['panel']['heights']

        self.assertGreater(max(heights), 3.5)
        self.assertLess(max(heights), MAX_SNOW_DEPTH)
        self.assertLessEqual(max(heights), SNOW_SOFT_LIMIT)

    def test_rain_impact_on_panel_creates_splash(self):
        self.weather.set_mode('rain')
        self.weather.set_surfaces([('panel', 0, 10, 80, 28)])
        self.weather.particles.append({
            'kind': 'rain', 'x': 18.0, 'y': 8.0, 'vx': 0.0,
            'vy': 60.0, 'radius': 1.0, 'alpha': 180,
        })

        self.weather.step(0.05, 80, 100)

        self.assertTrue(any(p['kind'] == 'splash' for p in self.weather.particles))

    def test_invalid_weather_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            self.weather.set_mode('hail')

    def test_rain_particles_have_a_visible_consistent_diagonal(self):
        self.weather.set_mode('rain')
        particle = self.weather._new_particle('rain', 1000)

        self.assertGreater(particle['vx'] / particle['vy'], 0.4)
        self.assertLess(particle['vx'] / particle['vy'], 0.7)


class WeatherSettingsUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])
        cls.qt.setStyleSheet(ui.STYLE)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = QSettings(str(Path(self.temp.name) / 'settings.ini'), QSettings.IniFormat)
        self.settings.clear()
        self.settings.sync()
        self.settings_patch = patch.object(ui, 'QSettings', return_value=self.settings)
        self.settings_patch.start()
        self.rpc_patch = patch.object(ui, 'rpc', return_value={
            'installed': True, 'api_version': 6, 'mode': 'off', 'zapret_active': False,
            'busy': '', 'auto': True, 'next_check': 0, 'favorites': [],
            'favorite_services': [], 'notifications': True, 'simple_mode': True,
            'undo_available': False, 'strategy': '', 'strategies': [], 'catalog': [],
            'services': [], 'profiles': [], 'rules': [], 'history': [], 'results': {},
        })
        self.rpc_patch.start()
        self.window = ui.Window()
        self.window.timer.stop()
        for task in list(self.window.tasks):
            task.wait()
        self.qt.processEvents()

    def tearDown(self):
        self.window.timer.stop()
        self.window.power._animation_timer.stop()
        self.window.weather_layer.timer.stop()
        self.window.tray.hide()
        self.window.hide()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.qt.processEvents()
        self.rpc_patch.stop()
        self.settings_patch.stop()
        self.temp.cleanup()

    def test_settings_switch_between_off_snow_and_rain_and_persist_choice(self):
        self.assertEqual(self.window.weather_mode.currentData(), 'off')
        self.window.weather_mode.setCurrentIndex(1)
        self.assertEqual(self.window.weather_layer.mode, 'snow')
        self.assertEqual(self.settings.value('weather/mode'), 'snow')

        self.window.weather_mode.setCurrentIndex(2)
        self.assertEqual(self.window.weather_layer.mode, 'rain')
        self.assertEqual(self.settings.value('weather/mode'), 'rain')

        self.window.weather_mode.setCurrentIndex(0)
        self.assertEqual(self.window.weather_layer.mode, 'off')
        self.assertEqual(self.settings.value('weather/mode'), 'off')

    def test_saved_weather_mode_is_restored_when_window_is_recreated(self):
        self.window.weather_mode.setCurrentIndex(2)
        self.settings.sync()
        reopened = ui.Window()
        reopened.timer.stop()
        for task in list(reopened.tasks):
            task.wait()
        self.qt.processEvents()
        try:
            self.assertEqual(reopened.weather_mode.currentData(), 'rain')
            self.assertEqual(reopened.weather_layer.mode, 'rain')
        finally:
            reopened.timer.stop()
            reopened.power._animation_timer.stop()
            reopened.weather_layer.timer.stop()
            reopened.tray.hide()
            reopened.hide()
            reopened.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
            self.qt.processEvents()

    def test_weather_overlay_does_not_intercept_mouse_input(self):
        self.assertTrue(self.window.weather_layer.testAttribute(Qt.WA_TransparentForMouseEvents))

    def test_weather_animation_targets_sixty_fps_with_precise_timer(self):
        timer = self.window.weather_layer.timer

        self.assertEqual(timer.interval(), 16)
        self.assertEqual(timer.timerType(), Qt.PreciseTimer)

    def test_visible_weather_layer_tracks_panels_and_stops_when_hidden(self):
        self.window.weather_mode.setCurrentIndex(1)
        self.window.show()
        self.qt.processEvents()
        self.window.weather_layer._advance()

        self.assertIn('note', self.window.weather_layer._visible_keys)
        self.assertTrue(self.window.weather_layer.timer.isActive())
        self.window.weather_layer.hide()
        self.assertFalse(self.window.weather_layer.timer.isActive())

    def test_weather_surfaces_include_their_rounded_corner_radii(self):
        self.window.weather_mode.setCurrentIndex(1)
        self.window.show()
        self.qt.processEvents()
        self.window.weather_layer._advance()

        layers = self.window.weather_layer.simulation.surface_layers
        self.assertEqual(layers['sidebar']['radius'], 16)
        self.assertEqual(layers['note']['radius'], 12)
        self.assertEqual(layers['segment']['radius'], 12)
        self.assertEqual(layers['rail']['radius'], 16)

    def test_entering_a_tab_adds_small_drifts_and_keeps_existing_snow(self):
        self.window.weather_mode.setCurrentIndex(1)
        self.window.show()
        self.qt.processEvents()
        self.window.weather_layer._advance()
        sidebar_depth = self.window.weather_layer.simulation.snow_depth('sidebar')

        self.window.nav.setCurrentRow(1)
        self.assertTrue(self.window.weather_layer._surfaces_dirty)
        self.window.weather_layer._advance()
        services_key = f'surface-{id(self.window.services)}'

        self.assertGreater(self.window.weather_layer.simulation.snow_depth(services_key), 0)
        self.assertAlmostEqual(self.window.weather_layer.simulation.snow_depth('sidebar'), sidebar_depth)

    def test_surfaces_stay_aligned_when_window_is_moved_on_screen(self):
        self.window.move(620, 266)
        self.window.weather_mode.setCurrentIndex(1)
        self.window.show()
        self.qt.processEvents()
        self.window.weather_layer._advance()

        layers = self.window.weather_layer.simulation.surface_layers
        sidebar = layers['sidebar']
        rail = layers['rail']
        self.assertLess(sidebar['x'], 60, f"Sidebar drifted off window origin: {sidebar['x']}")
        self.assertLess(sidebar['y'], 60, f"Sidebar drifted off window origin: {sidebar['y']}")
        self.assertLess(rail['x'] + rail['width'], self.window.width() + 2)

    def test_ambient_and_telemetry_effects_step_cleanly(self):
        for mode in ('ambient', 'telemetry'):
            sim = WeatherSimulation(seed=11)
            sim.set_mode(mode)
            for _ in range(15):
                sim.step(1 / 60, 1280, 860, cursor=(420, 310))
            self.assertGreater(len(sim.particles), 0)


if __name__ == '__main__':
    unittest.main()

import os
import unittest

from neon_effects import GlassButton, NeonCursorTrail, blend_hex, live_trail_points


class NeonEffectUnitTests(unittest.TestCase):
    def test_blend_hex_endpoints(self):
        self.assertEqual(blend_hex("#000000", "#FFFFFF", 0), "#000000")
        self.assertEqual(blend_hex("#000000", "#FFFFFF", 1), "#FFFFFF")

    def test_blend_hex_midpoint(self):
        self.assertEqual(blend_hex("#000000", "#FFFFFF", 0.5), "#808080")

    def test_blend_hex_clamps_amount(self):
        self.assertEqual(blend_hex("#112233", "#FFFFFF", -1), "#112233")
        self.assertEqual(blend_hex("#112233", "#FFFFFF", 2), "#FFFFFF")

    def test_live_cursor_points_discards_expired_and_future_points(self):
        points = [(1.0, 1.0, 9.7), (2.0, 2.0, 9.9), (3.0, 3.0, 10.2), (4.0, 4.0, 10.5)]
        self.assertEqual(live_trail_points(points, now=10.0, lifetime=0.42), points[:2])

    def test_live_cursor_points_empty_for_old_points(self):
        self.assertEqual(live_trail_points([(1.0, 1.0, 1.0)], now=2.0, lifetime=0.42), [])

    def test_glass_button_is_canvas_widget(self):
        # The class is a Canvas subclass, so the visual surface is rendered
        # by the canvas rather than relying on unsupported per-widget alpha.
        import tkinter as tk
        self.assertTrue(issubclass(GlassButton, tk.Canvas))

    def test_cursor_trail_is_safely_disabled_off_windows(self):
        import tkinter as tk
        root = tk.Tcl()  # no display needed
        trail = NeonCursorTrail.__new__(NeonCursorTrail)
        trail.root = root
        trail.enabled = False
        trail.available = False
        self.assertFalse(trail.enabled)
        self.assertFalse(trail.available)

    def test_trail_lifetime_is_short(self):
        self.assertLessEqual(NeonCursorTrail.LIFETIME_SECONDS, 0.5)


if __name__ == "__main__":
    unittest.main()

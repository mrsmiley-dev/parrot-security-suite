import unittest

from parrot_gui import app


class ThemeTests(unittest.TestCase):
    def test_light_palette_is_applied(self):
        app.apply_palette("light")
        self.assertEqual(app.BG, "#f3f6fb")
        self.assertEqual(app.TEXT, "#0f172a")
        self.assertEqual(app.SEVERITY_PILL["CRITICAL"][0], "#fee2e2")
        app.apply_palette("dark")
        self.assertEqual(app.BG, "#0a0f1c")
        self.assertEqual(app.TEXT, "#e6edf7")

    def test_unknown_mode_falls_back_to_dark(self):
        app.apply_palette("unknown")
        self.assertEqual(app.BG, "#0a0f1c")


if __name__ == "__main__":
    unittest.main()

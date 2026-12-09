import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from app import RenatApp, bundled_path


class _ThemeStub:
    def __init__(self, value: str):
        self.value = value

    def get(self) -> str:
        return self.value


class NeonUiAssetTests(unittest.TestCase):
    def test_neon_palette_uses_purple_and_magenta_accents(self):
        app = RenatApp.__new__(RenatApp)
        app.theme_var = _ThemeStub("Неон")
        palette = app._theme_palette()
        self.assertEqual(palette["accent"], "#B53CFF")
        self.assertEqual(palette["accent_alt"], "#FF4FCB")
        self.assertEqual(palette["nav_glow"], "#D64BFF")

    def test_wallpaper_asset_is_packaged_with_source(self):
        wallpaper = bundled_path("assets/anime_wallpaper.png")
        self.assertTrue(wallpaper.is_file())
        self.assertGreater(wallpaper.stat().st_size, 100_000)

    def test_bundled_path_uses_pyinstaller_extract_directory(self):
        fake_bundle = Path("/tmp/renat-pyinstaller-test")
        with patch.object(sys, "_MEIPASS", str(fake_bundle), create=True):
            self.assertEqual(bundled_path("assets/anime_wallpaper.png"), fake_bundle / "assets/anime_wallpaper.png")


if __name__ == "__main__":
    unittest.main()

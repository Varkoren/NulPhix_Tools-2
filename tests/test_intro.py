import io
import sys
import unittest
from unittest.mock import patch
from nullphyx.cli import logo, ui, menu


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Intro(unittest.TestCase):
    def test_layout(self):
        for cols, rows in ((32, 10), (80, 24), (120, 40), (200, 60)):
            with self.subTest(size=(cols, rows)):
                pixels = logo.raster(cols - 2, rows - 3)
                self.assertLessEqual(len(pixels[0]), cols - 2)
                self.assertLessEqual(len(logo.render(pixels)), rows - 3)
                self.assertIn("▀", "".join(logo.render(pixels)))
                with patch("shutil.get_terminal_size", return_value=(cols, rows)), patch(
                        "sys.stdout", new_callable=Terminal) as stream, patch("time.sleep"):
                    ui.write_logo()
                    self.assertIn("100%", stream.getvalue())
                    stream.seek(0)
                    stream.truncate()
                    menu.draw_main_menu()
                    self.assertIn("wi-fi", stream.getvalue())
                    self.assertIn("open door", stream.getvalue())
                    self.assertEqual("▀" in stream.getvalue(), cols >= 75)

    def test_skip(self):
        with patch.object(sys, "argv", ["main.py", "--no-intro"]), patch(
                "sys.stdout", new_callable=Terminal) as stream:
            ui.boot()
            self.assertFalse(stream.getvalue())

    def test_restore_cursor(self):
        with patch("sys.stdout", new_callable=Terminal) as stream, patch.object(
                ui, "matrix_rain", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                ui.boot()
            self.assertTrue(stream.getvalue().endswith("\033[?25h"))

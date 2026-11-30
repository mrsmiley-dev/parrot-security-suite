import io
import unittest
from unittest.mock import patch

from parrot_password.analyzer import analyze_password
from parrot_password.ui import TerminalUI, run_interactive


class FakeStream(io.StringIO):
    def isatty(self):
        return False


class UiTests(unittest.TestCase):
    def test_banner_and_panel_render_without_color(self):
        stdout = FakeStream()
        ui = TerminalUI(stdin=FakeStream(), stdout=stdout, color=False)
        ui.banner("0.1.0")
        ui.panel("Test", ["Hello"])
        text = stdout.getvalue()
        self.assertIn("PASSWORD STRENGTH ANALYZER", text)
        self.assertIn("v0.1.0", text)
        self.assertNotIn("\033[", text)

    def test_analysis_dashboard_does_not_echo_password(self):
        stdout = FakeStream()
        ui = TerminalUI(stdin=FakeStream(), stdout=stdout, color=False)
        secret = "DoNotEcho-123!"
        ui.show_analysis(analyze_password(secret))
        self.assertNotIn(secret, stdout.getvalue())
        self.assertIn("Analysis complete", stdout.getvalue())

    def test_numbered_choice_fallback(self):
        ui = TerminalUI(stdin=FakeStream("2\n"), stdout=FakeStream(), color=False)
        self.assertEqual(ui.choose("Menu", [("One", "First"), ("Two", "Second")]), 1)

    def test_interactive_requires_terminal(self):
        stderr = FakeStream()
        with patch("parrot_password.ui.sys.stdin", FakeStream()), patch("parrot_password.ui.sys.stdout", FakeStream()), patch("parrot_password.ui.sys.stderr", stderr):
            code = run_interactive(catalog="checks", version="0.1.0")
        self.assertEqual(code, 2)
        self.assertIn("requires a terminal", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

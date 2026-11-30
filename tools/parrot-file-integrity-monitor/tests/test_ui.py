import io
import unittest
from unittest.mock import patch

from parrot_fim.core import CheckResult
from parrot_fim.ui import TerminalUI, run_interactive


class FakeStream(io.StringIO):
    def isatty(self):
        return False


class UiTests(unittest.TestCase):
    def test_banner_renders_version(self):
        stdout = FakeStream()
        ui = TerminalUI(stdin=FakeStream(), stdout=stdout, color=False)
        ui.banner("0.1.0")
        text = stdout.getvalue()
        self.assertIn("FILE INTEGRITY MONITOR", text)
        self.assertIn("v0.1.0", text)
        self.assertNotIn("\033[", text)

    def test_result_dashboard_shows_changes(self):
        stdout = FakeStream()
        ui = TerminalUI(stdin=FakeStream(), stdout=stdout, color=False)
        result = CheckResult("now", "baseline")
        from parrot_fim.core import Change
        result.changes.append(Change("/tmp/a", "modified", "HIGH", "Content hash changed"))
        ui.show_result(result)
        text = stdout.getvalue()
        self.assertIn("CHANGES DETECTED", text)
        self.assertIn("/tmp/a", text)

    def test_numbered_choice_fallback(self):
        ui = TerminalUI(stdin=FakeStream("2\n"), stdout=FakeStream(), color=False)
        self.assertEqual(ui.choose("Menu", [("One", "First"), ("Two", "Second")]), 1)

    def test_interactive_requires_terminal(self):
        stderr = FakeStream()
        with patch("parrot_fim.ui.sys.stdin", FakeStream()), patch("parrot_fim.ui.sys.stdout", FakeStream()), patch("parrot_fim.ui.sys.stderr", stderr):
            code = run_interactive(version="0.1.0")
        self.assertEqual(code, 2)
        self.assertIn("requires a terminal", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

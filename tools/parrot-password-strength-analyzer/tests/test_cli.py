import contextlib
import io
import json
import unittest
from unittest.mock import patch

from parrot_password.cli import main


class CliTests(unittest.TestCase):
    def run_main(self, arguments, stdin_text=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        stdin = io.StringIO(stdin_text or "")
        with patch("parrot_password.cli.sys.stdin", stdin), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_weak_password_from_stdin_fails_default_threshold(self):
        code, output, error = self.run_main(["analyze", "--stdin", "--format", "json"], "password123\n")
        self.assertEqual(code, 1)
        self.assertEqual(error, "")
        self.assertEqual(json.loads(output)["score"], 0)

    def test_strong_password_from_stdin_passes(self):
        code, output, error = self.run_main(["analyze", "--stdin", "--format", "json"], "vQ7#tL2!zR9@wM4$\n")
        self.assertEqual(code, 0)
        self.assertGreaterEqual(json.loads(output)["score"], 3)

    def test_policy_failure_can_control_exit_code(self):
        code, _, _ = self.run_main(["analyze", "--stdin", "--fail-policy", "--require-symbol"], "alllowercaseonly\n")
        self.assertEqual(code, 1)

    def test_generate_json_count(self):
        code, output, error = self.run_main(["generate", "--mode", "password", "--length", "16", "--count", "3", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(len(data), 3)
        self.assertTrue(all(len(item["value"]) == 16 for item in data))

    def test_generate_passphrase_text(self):
        code, output, error = self.run_main(["generate", "--mode", "passphrase", "--words", "5"])
        self.assertEqual(code, 0)
        self.assertEqual(len(output.strip().split("-")), 5)

    def test_banner_and_checks(self):
        code, output, _ = self.run_main(["banner", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("v0.1.0", output)
        code, output, _ = self.run_main(["checks"])
        self.assertEqual(code, 0)
        self.assertIn("PWD-001", output)

    def test_ui_requires_terminal(self):
        code, output, error = self.run_main(["ui"])
        self.assertEqual(code, 2)
        self.assertIn("requires a terminal", error)


if __name__ == "__main__":
    unittest.main()

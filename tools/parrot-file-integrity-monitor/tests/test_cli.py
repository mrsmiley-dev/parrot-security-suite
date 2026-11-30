import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from parrot_fim.cli import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.watch = self.root / "watch"
        self.watch.mkdir()
        (self.watch / "a.txt").write_text("alpha", encoding="utf-8")
        self.database = self.root / "baseline.db"

    def tearDown(self):
        self.temporary.cleanup()

    def run_main(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_init_check_and_change_exit_code(self):
        code, output, error = self.run_main(["init", str(self.watch), "--database", str(self.database), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertGreater(json.loads(output)["entries"], 0)
        code, output, error = self.run_main(["check", "--database", str(self.database), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertFalse(json.loads(output)["changed"])
        (self.watch / "a.txt").write_text("changed", encoding="utf-8")
        code, output, error = self.run_main(["check", "--database", str(self.database), "--format", "json"])
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(output)["changed"])

    def test_watch_json_duration(self):
        self.run_main(["init", str(self.watch), "--database", str(self.database)])
        code, output, error = self.run_main(["watch", "--database", str(self.database), "--interval", "0.05", "--duration", "0.08", "--format", "json"])
        self.assertEqual(code, 0)
        lines = [line for line in output.splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 1)
        self.assertIn("summary", json.loads(lines[0]))

    def test_status_and_banner(self):
        self.run_main(["init", str(self.watch), "--database", str(self.database)])
        code, output, _ = self.run_main(["status", "--database", str(self.database), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output)["initialized"])
        code, output, _ = self.run_main(["banner", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("FILE INTEGRITY MONITOR", output)
        self.assertIn("v0.1.0", output)

    def test_missing_baseline_is_clean_error(self):
        code, output, error = self.run_main(["check", "--database", str(self.database)])
        self.assertEqual(code, 2)
        self.assertIn("No baseline found", error)

    def test_ui_requires_terminal(self):
        code, output, error = self.run_main(["ui"])
        self.assertEqual(code, 2)
        self.assertIn("requires a terminal", error)


if __name__ == "__main__":
    unittest.main()

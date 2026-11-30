import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from parrot_network.cli import main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "net").mkdir(parents=True)
        (self.root / "net/dev").write_text(
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n",
            encoding="utf-8",
        )
        for name in ("tcp", "tcp6", "udp", "udp6"):
            (self.root / "net" / name).write_text("", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def run_main(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_snapshot_json(self):
        code, output, error = self.run_main(["snapshot", "--proc-root", str(self.root), "--no-process", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(output)
        self.assertEqual(data["interfaces"][0]["name"], "eth0")
        self.assertTrue(data["metadata"]["read_only"])

    def test_interfaces_text(self):
        code, output, error = self.run_main(["interfaces", "--proc-root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("eth0", output)

    def test_monitor_json_duration(self):
        code, output, error = self.run_main([
            "monitor", "--proc-root", str(self.root), "--no-process",
            "--interval", "0.05", "--duration", "0.08", "--format", "json",
        ])
        self.assertEqual(code, 0)
        lines = [line for line in output.splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 1)
        self.assertIn("rates", json.loads(lines[0]))

    def test_banner_and_checks(self):
        code, output, _ = self.run_main(["banner", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("NETWORK TRAFFIC MONITOR", output)
        self.assertIn("v0.1.0", output)
        code, output, _ = self.run_main(["checks"])
        self.assertEqual(code, 0)
        self.assertIn("NET-004", output)

    def test_ui_requires_terminal(self):
        code, output, error = self.run_main(["ui"])
        self.assertEqual(code, 2)
        self.assertIn("requires a terminal", error)


if __name__ == "__main__":
    unittest.main()

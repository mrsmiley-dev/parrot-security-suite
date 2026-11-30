import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from parrot_gui.firewall import (
    FirewallController,
    FirewallError,
    build_rule_args,
    parse_numbered,
    parse_verbose,
    ssh_lockout_warning,
)

VERBOSE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
"""

NUMBERED = """Status: active

To                         Action      From
--                         ------      ----
[ 1] 22/tcp                 ALLOW IN    Anywhere
[ 2] 80/tcp                 DENY IN     Anywhere
[ 3] Anywhere               ALLOW IN    192.168.1.0/24
"""


class FirewallTests(unittest.TestCase):
    def test_parse_verbose(self):
        parsed = parse_verbose(VERBOSE)
        self.assertEqual(parsed["status"], "active")
        self.assertEqual(parsed["logging"], "on (low)")
        self.assertEqual(parsed["defaults"]["incoming"], "deny")
        self.assertEqual(parsed["defaults"]["outgoing"], "allow")

    def test_parse_numbered(self):
        rules = parse_numbered(NUMBERED)
        self.assertEqual(len(rules), 3)
        self.assertEqual(rules[0].number, 1)
        self.assertEqual(rules[0].to, "22/tcp")
        self.assertEqual(rules[1].action, "DENY IN")
        self.assertEqual(rules[2].source, "192.168.1.0/24")

    def test_build_rule_args(self):
        self.assertEqual(build_rule_args("allow", port="22", protocol="tcp", direction="in"), ["allow", "in", "to", "any", "port", "22", "proto", "tcp"])
        self.assertEqual(build_rule_args("deny", source="10.0.0.0/8"), ["deny", "from", "10.0.0.0/8"])
        with self.assertRaises(FirewallError):
            build_rule_args("allow")
        with self.assertRaises(FirewallError):
            build_rule_args("allow", port="abc")

    def test_controller_uses_privileged_ufw_and_force_delete(self):
        calls = []

        def runner(command, timeout):
            calls.append(command)
            if "status" in command and "verbose" in command:
                return subprocess.CompletedProcess(command, 0, VERBOSE, "")
            if "status" in command and "numbered" in command:
                return subprocess.CompletedProcess(command, 0, NUMBERED, "")
            return subprocess.CompletedProcess(command, 0, "ok", "")

        controller = FirewallController(runner)
        status = controller.status()
        self.assertTrue(status["active"])
        self.assertEqual(len(status["rules"]), 3)
        controller.delete_rule(2)
        self.assertTrue(any(command[-3:] == ["--force", "delete", "2"] for command in calls))
        self.assertTrue(all(command[0] in {"pkexec", "sudo"} for command in calls))

    def test_backup_writes_file(self):
        def runner(command, timeout):
            return subprocess.CompletedProcess(command, 0, "data", "")

        controller = FirewallController(runner)
        with tempfile.TemporaryDirectory() as directory:
            path = controller.backup(directory)
            self.assertTrue(Path(path).is_file())
            self.assertIn("UFW backup", Path(path).read_text())

    def test_ssh_lockout_warning(self):
        status = {"rules": [{"to": "80/tcp", "action": "ALLOW IN"}]}
        with patch.dict(os.environ, {"SSH_CONNECTION": "1"}):
            self.assertIsNotNone(ssh_lockout_warning(status))
        status["rules"].append({"to": "22/tcp", "action": "ALLOW IN"})
        with patch.dict(os.environ, {"SSH_CONNECTION": "1"}):
            self.assertIsNone(ssh_lockout_warning(status))


if __name__ == "__main__":
    unittest.main()

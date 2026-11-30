import unittest

from parrot_gui import system_info


class SystemInfoTests(unittest.TestCase):
    def test_collect_has_expected_sections(self):
        data = system_info.collect()
        for key in ("hostname", "os", "kernel", "uptime", "cpu", "memory", "disk", "interfaces", "firewall", "security"):
            self.assertIn(key, data)
        self.assertIn("percent", data["memory"])
        self.assertIn("active", data["firewall"])

    def test_format_uptime(self):
        self.assertEqual(system_info.format_uptime(60), "1m")
        self.assertEqual(system_info.format_uptime(3600), "1h 0m")
        self.assertEqual(system_info.format_uptime(86400 + 3600), "1d 1h 0m")

    def test_human_bytes(self):
        self.assertEqual(system_info.human_bytes(1024), "1.0 KiB")

    def test_risk_score(self):
        self.assertEqual(system_info.risk_score({"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}), (0, "Low"))
        score, label = system_info.risk_score({"CRITICAL": 4})
        self.assertEqual(score, 100)
        self.assertEqual(label, "Critical")


if __name__ == "__main__":
    unittest.main()

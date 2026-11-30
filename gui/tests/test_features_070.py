import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from parrot_gui import hardening, reports, scheduler


class FeatureTests(unittest.TestCase):
    def test_hardening_apply_unknown_action(self):
        with self.assertRaises(RuntimeError):
            hardening.apply_action("unknown")

    def test_pdf_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.pdf"
            reports.generate_pdf(path)
            self.assertTrue(path.is_file())
            self.assertGreater(path.stat().st_size, 1000)

    def test_pdf_schedule(self):
        with tempfile.TemporaryDirectory() as directory:
            schedule = {"id": 1, "name": "pdf", "kind": "pdf-report", "target": directory, "interval_minutes": 60}
            with patch("parrot_gui.scheduler.record_scan"), patch("parrot_gui.scheduler.notify_new_alerts"):
                result = scheduler.execute_schedule(schedule)
            self.assertTrue(Path(result["path"]).is_file())


if __name__ == "__main__":
    unittest.main()

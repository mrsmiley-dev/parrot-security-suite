import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from parrot_gui import storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Path(self.temporary.name) / "test.db"

    def tearDown(self):
        self.temporary.cleanup()

    def test_settings_roundtrip(self):
        storage.set_setting("alert_threshold", "MEDIUM", self.db)
        self.assertEqual(storage.get_setting("alert_threshold", self.db), "MEDIUM")
        self.assertEqual(storage.all_settings(self.db)["retention_days"], "30")

    def test_record_scan_creates_history_and_threshold_alerts(self):
        result = {"summary": {"TOTAL": 2}, "findings": [
            {"severity": "HIGH", "title": "High issue", "description": "d", "target": "t"},
            {"severity": "LOW", "title": "Low issue", "description": "d", "target": "t"},
        ]}
        scan_id = storage.record_scan("vulnerability", "t", result, self.db)
        self.assertGreater(scan_id, 0)
        self.assertEqual(len(storage.list_scans(path=self.db)), 1)
        alerts = storage.list_alerts(path=self.db)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_alert_acknowledgement(self):
        storage.record_alert("firewall", "MEDIUM", "Changed", "detail", path=self.db)
        alert = storage.list_alerts(path=self.db)[0]
        storage.acknowledge_alert(alert["id"], self.db)
        self.assertEqual(storage.list_alerts(path=self.db), [])
        self.assertEqual(len(storage.list_alerts(include_acknowledged=True, path=self.db)), 1)

    def test_schedule_lifecycle(self):
        schedule_id = storage.add_schedule("nightly", "network", "", 60, self.db)
        schedules = storage.list_schedules(self.db)
        self.assertEqual(len(schedules), 1)
        self.assertEqual(storage.due_schedules(path=self.db), [])
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        connection = storage.connect(self.db)
        connection.execute("UPDATE schedules SET next_run=?", (past,))
        connection.commit()
        connection.close()
        due = storage.due_schedules(path=self.db)
        self.assertEqual(due[0]["id"], schedule_id)
        storage.mark_schedule_run(schedule_id, 60, self.db)
        self.assertEqual(storage.due_schedules(path=self.db), [])
        storage.set_schedule_enabled(schedule_id, False, self.db)
        storage.delete_schedule(schedule_id, self.db)
        self.assertEqual(storage.list_schedules(self.db), [])


if __name__ == "__main__":
    unittest.main()

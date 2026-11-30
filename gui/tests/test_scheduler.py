import unittest
from unittest.mock import patch

from parrot_gui import scheduler


class SchedulerTests(unittest.TestCase):
    def test_schedule_commands(self):
        self.assertEqual(scheduler.schedule_command("network", ""), ("network", ["snapshot", "--format", "json", "--no-process"]))
        self.assertEqual(scheduler.schedule_command("fim", "base.db"), ("fim", ["check", "--database", "base.db", "--format", "json"]))
        self.assertEqual(scheduler.schedule_command("vulnerability-deps", "."), ("vulnerability", ["deps", ".", "--format", "json"]))
        with self.assertRaises(ValueError):
            scheduler.schedule_command("vulnerability-web", "")

    def test_execute_schedule_records_result(self):
        schedule = {"id": 1, "name": "test", "kind": "network", "target": "", "interval_minutes": 60}
        with patch("parrot_gui.scheduler.run_json", return_value={"summary": {"TOTAL": 0}}) as run, patch("parrot_gui.scheduler.record_scan") as record, patch("parrot_gui.scheduler.notify_new_alerts"):
            result = scheduler.execute_schedule(schedule)
        self.assertEqual(result["summary"]["TOTAL"], 0)
        run.assert_called_once()
        record.assert_called_once()

    def test_run_due_schedules_marks_failed_runs(self):
        schedule = {"id": 1, "name": "test", "kind": "network", "target": "", "interval_minutes": 60}
        with patch("parrot_gui.storage.due_schedules", return_value=[schedule]), patch("parrot_gui.scheduler.execute_schedule", side_effect=RuntimeError("boom")), patch("parrot_gui.scheduler.mark_schedule_run") as mark:
            outcomes = scheduler.run_due_schedules()
        self.assertFalse(outcomes[0]["ok"])
        mark.assert_called_once()


if __name__ == "__main__":
    unittest.main()

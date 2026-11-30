import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from parrot_gui import notifications, storage


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Path(self.temporary.name) / "test.db"

    def tearDown(self):
        self.temporary.cleanup()

    def test_send_notification_uses_notify_send(self):
        with patch("parrot_gui.notifications.shutil.which", return_value="/usr/bin/notify-send"), patch("parrot_gui.notifications.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            self.assertTrue(notifications.send_notification("Title", "Message", "critical"))
        self.assertEqual(run.call_args[0][0][0], "notify-send")

    def test_notify_new_alerts_only_once(self):
        storage.record_alert("vulnerability", "HIGH", "Issue", "detail", path=self.db)
        with patch("parrot_gui.notifications.send_notification", return_value=True) as send:
            self.assertEqual(notifications.notify_new_alerts(self.db), 1)
            self.assertEqual(notifications.notify_new_alerts(self.db), 0)
        send.assert_called_once()
        self.assertEqual(storage.get_setting("last_notified_alert_id", self.db), "1")

    def test_notifications_can_be_disabled(self):
        storage.set_setting("notifications_enabled", "0", self.db)
        storage.record_alert("vulnerability", "HIGH", "Issue", "detail", path=self.db)
        with patch("parrot_gui.notifications.send_notification") as send:
            self.assertEqual(notifications.notify_new_alerts(self.db), 0)
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()

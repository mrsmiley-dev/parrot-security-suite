"""Desktop notifications via notify-send."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from . import storage
from .assets import asset_path

URGENCY = {"CRITICAL": "critical", "HIGH": "critical", "MEDIUM": "normal", "LOW": "low", "INFO": "low"}


def send_notification(title: str, message: str, urgency: str = "normal") -> bool:
    if not shutil.which("notify-send"):
        return False
    command = [
        "notify-send",
        "--app-name=Parrot Security Suite",
        f"--urgency={urgency}",
        f"--icon={asset_path('parrot-256.png')}",
        title,
        message,
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        return completed.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def notify_new_alerts(db_path: str | Path | None = None) -> int:
    settings = storage.all_settings(db_path)
    if settings.get("notifications_enabled", "1") != "1":
        return 0
    last_notified = int(settings.get("last_notified_alert_id", "0") or 0)
    alerts = storage.list_alerts(include_acknowledged=False, path=db_path)
    new_alerts = [alert for alert in alerts if alert["id"] > last_notified]
    if not new_alerts:
        return 0
    newest = max(alert["id"] for alert in new_alerts)
    top = max(new_alerts, key=lambda item: storage.SEVERITY_RANK.get(item["severity"], 0))
    title = f"Parrot Security: {len(new_alerts)} new alert(s)"
    message = f"{top['severity']}: {top['title']}"
    send_notification(title, message, URGENCY.get(top["severity"], "normal"))
    storage.set_setting("last_notified_alert_id", str(newest), db_path)
    return len(new_alerts)

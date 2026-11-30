"""Scheduled scan execution and optional systemd user timer management."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from .backend import run_json
from .notifications import notify_new_alerts
from .storage import mark_schedule_run, record_scan

SCHEDULE_KINDS = {
    "vulnerability-system": "Vulnerability: local system",
    "vulnerability-deps": "Vulnerability: dependencies",
    "network": "Network snapshot",
    "fim": "File integrity check",
    "pdf-report": "PDF report",
}


def schedule_command(kind: str, target: str) -> tuple[str, list[str]]:
    if kind == "vulnerability-system":
        return "vulnerability", ["system", "--format", "json", "--skip-packages"]
    if kind == "vulnerability-deps":
        return "vulnerability", ["deps", target or ".", "--format", "json"]
    if kind == "network":
        return "network", ["snapshot", "--format", "json", "--no-process"]
    if kind == "fim":
        return "fim", ["check", "--database", target or ".parrot-fim.db", "--format", "json"]
    raise ValueError(f"Unknown schedule kind: {kind}")


def execute_schedule(schedule: dict[str, Any], db_path: str | Path | None = None) -> dict[str, Any]:
    if schedule["kind"] == "pdf-report":
        from datetime import datetime, timezone
        from .reports import default_report_dir, generate_pdf

        directory = Path(schedule.get("target") or default_report_dir()).expanduser()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = directory / f"parrot-report-{stamp}.pdf"
        generate_pdf(path)
        record_scan("report", str(path), {"summary": {"TOTAL": 0}}, db_path)
        return {"summary": {"TOTAL": 0}, "path": str(path)}
    tool, arguments = schedule_command(schedule["kind"], schedule.get("target", ""))
    result = run_json(tool, arguments)
    record_scan(tool, schedule.get("target") or schedule["kind"], result, db_path)
    notify_new_alerts(db_path)
    return result


def run_due_schedules(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    from .storage import due_schedules

    outcomes = []
    for schedule in due_schedules(path=db_path):
        try:
            result = execute_schedule(schedule, db_path)
            outcomes.append({"id": schedule["id"], "name": schedule["name"], "ok": True, "summary": result.get("summary", {})})
        except Exception as exc:
            outcomes.append({"id": schedule["id"], "name": schedule["name"], "ok": False, "error": str(exc)})
        finally:
            mark_schedule_run(schedule["id"], int(schedule["interval_minutes"]), db_path)
    return outcomes


def _user_unit_directory() -> Path:
    return Path.home() / ".config/systemd/user"


def timer_status() -> str:
    try:
        completed = subprocess.run(["systemctl", "--user", "is-active", "parrot-gui-scan.timer"], capture_output=True, text=True, check=False)
        return completed.stdout.strip() or "unknown"
    except OSError:
        return "unavailable"


def install_timer() -> dict[str, Any]:
    directory = _user_unit_directory()
    directory.mkdir(parents=True, exist_ok=True)
    executable = f"{sys.executable} -m parrot_gui.runner"
    service = directory / "parrot-gui-scan.service"
    timer = directory / "parrot-gui-scan.timer"
    service.write_text(
        "[Unit]\nDescription=Parrot Security GUI scheduled scans\n\n[Service]\nType=oneshot\nExecStart=" + executable + "\n",
        encoding="utf-8",
    )
    timer.write_text(
        "[Unit]\nDescription=Run Parrot scheduled scans every 5 minutes\n\n[Timer]\nOnCalendar=*:0/5\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        encoding="utf-8",
    )
    commands = [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "parrot-gui-scan.timer"],
    ]
    outputs = []
    for command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        outputs.append({"command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr})
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or completed.stdout.strip() or "systemctl failed")
    return {"service": str(service), "timer": str(timer), "outputs": outputs}


def remove_timer() -> dict[str, Any]:
    directory = _user_unit_directory()
    outputs = []
    completed = subprocess.run(["systemctl", "--user", "disable", "--now", "parrot-gui-scan.timer"], capture_output=True, text=True, check=False)
    outputs.append({"returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr})
    for name in ("parrot-gui-scan.service", "parrot-gui-scan.timer"):
        path = directory / name
        if path.exists():
            path.unlink()
    subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True, check=False)
    return {"outputs": outputs}

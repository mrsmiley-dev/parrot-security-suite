"""SQLite storage for scan history, alerts, schedules, and settings."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEFAULT_SETTINGS = {
    "alert_threshold": "HIGH",
    "retention_days": "30",
    "projects_root": "",
    "appearance": "dark",
    "scaling": "1.0",
    "notifications_enabled": "1",
    "last_notified_alert_id": "0",
}


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def default_db_path() -> Path:
    return Path.home() / ".local/share/parrot-security-gui/parrot-gui.db"


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    database = Path(path).expanduser() if path else default_db_path()
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            tool TEXT NOT NULL,
            target TEXT NOT NULL,
            summary TEXT NOT NULL,
            result TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            detail TEXT NOT NULL,
            target TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            interval_minutes INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run TEXT NOT NULL DEFAULT '',
            next_run TEXT NOT NULL
        );
        """
    )
    connection.commit()
    return connection


def get_setting(key: str, path: str | Path | None = None) -> str:
    connection = connect(path)
    try:
        row = connection.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else DEFAULT_SETTINGS.get(key, "")
    finally:
        connection.close()


def set_setting(key: str, value: str, path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        connection.commit()
    finally:
        connection.close()


def all_settings(path: str | Path | None = None) -> dict[str, str]:
    values = dict(DEFAULT_SETTINGS)
    connection = connect(path)
    try:
        for row in connection.execute("SELECT key,value FROM settings"):
            values[row["key"]] = row["value"]
        return values
    finally:
        connection.close()


def _extract_alerts(tool: str, target: str, result: dict[str, Any]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    if tool in {"vulnerability", "password"}:
        for finding in result.get("findings", []):
            alerts.append({"severity": finding.get("severity", "INFO"), "title": finding.get("title", "Finding"), "detail": finding.get("description", ""), "target": finding.get("target", target)})
    elif tool == "network":
        for alert in result.get("alerts", []):
            alerts.append({"severity": alert.get("severity", "INFO"), "title": alert.get("title", "Network alert"), "detail": alert.get("detail", ""), "target": target})
    elif tool == "fim":
        for change in result.get("changes", []):
            alerts.append({"severity": change.get("severity", "INFO"), "title": f"{change.get('type', 'change').upper()} {change.get('path', '')}", "detail": change.get("detail", ""), "target": change.get("path", target)})
    return alerts


def record_scan(tool: str, target: str, result: dict[str, Any], path: str | Path | None = None) -> int:
    settings = all_settings(path)
    threshold = SEVERITY_RANK.get(settings.get("alert_threshold", "HIGH"), 3)
    summary = result.get("summary", {})
    connection = connect(path)
    try:
        cursor = connection.execute(
            "INSERT INTO scans(timestamp,tool,target,summary,result) VALUES(?,?,?,?,?)",
            (timestamp(), tool, target, json.dumps(summary), json.dumps(result)),
        )
        scan_id = int(cursor.lastrowid)
        for alert in _extract_alerts(tool, target, result):
            if SEVERITY_RANK.get(alert["severity"], 0) >= threshold:
                connection.execute(
                    "INSERT INTO alerts(timestamp,source,severity,title,detail,target) VALUES(?,?,?,?,?,?)",
                    (timestamp(), tool, alert["severity"], alert["title"], alert["detail"], alert["target"]),
                )
        retention = int(settings.get("retention_days", "30") or 30)
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention)).isoformat().replace("+00:00", "Z")
        connection.execute("DELETE FROM scans WHERE timestamp < ?", (cutoff,))
        connection.execute("DELETE FROM alerts WHERE timestamp < ? AND acknowledged=1", (cutoff,))
        connection.commit()
        return scan_id
    finally:
        connection.close()


def list_scans(tool: str | None = None, limit: int = 200, path: str | Path | None = None) -> list[dict[str, Any]]:
    connection = connect(path)
    try:
        if tool:
            rows = connection.execute("SELECT * FROM scans WHERE tool=? ORDER BY id DESC LIMIT ?", (tool, limit)).fetchall()
        else:
            rows = connection.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def get_scan(scan_id: int, path: str | Path | None = None) -> dict[str, Any] | None:
    connection = connect(path)
    try:
        row = connection.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None
    finally:
        connection.close()


def delete_scan(scan_id: int, path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        connection.commit()
    finally:
        connection.close()


def record_alert(source: str, severity: str, title: str, detail: str, target: str = "local-system", path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute(
            "INSERT INTO alerts(timestamp,source,severity,title,detail,target) VALUES(?,?,?,?,?,?)",
            (timestamp(), source, severity, title, detail, target),
        )
        connection.commit()
    finally:
        connection.close()


def list_alerts(include_acknowledged: bool = False, path: str | Path | None = None) -> list[dict[str, Any]]:
    connection = connect(path)
    try:
        query = "SELECT * FROM alerts"
        if not include_acknowledged:
            query += " WHERE acknowledged=0"
        query += " ORDER BY id DESC LIMIT 500"
        return [dict(row) for row in connection.execute(query).fetchall()]
    finally:
        connection.close()


def acknowledge_alert(alert_id: int, path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        connection.commit()
    finally:
        connection.close()


def acknowledge_all(path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("UPDATE alerts SET acknowledged=1")
        connection.commit()
    finally:
        connection.close()


def add_schedule(name: str, kind: str, target: str, interval_minutes: int, path: str | Path | None = None) -> int:
    if interval_minutes < 1:
        raise ValueError("Interval must be at least 1 minute")
    next_run = (datetime.now(timezone.utc) + timedelta(minutes=interval_minutes)).isoformat().replace("+00:00", "Z")
    connection = connect(path)
    try:
        cursor = connection.execute(
            "INSERT INTO schedules(name,kind,target,interval_minutes,next_run) VALUES(?,?,?,?,?)",
            (name, kind, target, interval_minutes, next_run),
        )
        connection.commit()
        return int(cursor.lastrowid)
    finally:
        connection.close()


def list_schedules(path: str | Path | None = None) -> list[dict[str, Any]]:
    connection = connect(path)
    try:
        return [dict(row) for row in connection.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()]
    finally:
        connection.close()


def set_schedule_enabled(schedule_id: int, enabled: bool, path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("UPDATE schedules SET enabled=? WHERE id=?", (1 if enabled else 0, schedule_id))
        connection.commit()
    finally:
        connection.close()


def delete_schedule(schedule_id: int, path: str | Path | None = None) -> None:
    connection = connect(path)
    try:
        connection.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
        connection.commit()
    finally:
        connection.close()


def due_schedules(now: datetime | None = None, path: str | Path | None = None) -> list[dict[str, Any]]:
    current = (now or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z")
    connection = connect(path)
    try:
        rows = connection.execute("SELECT * FROM schedules WHERE enabled=1 AND next_run <= ?", (current,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def mark_schedule_run(schedule_id: int, interval_minutes: int, path: str | Path | None = None) -> None:
    now = datetime.now(timezone.utc)
    connection = connect(path)
    try:
        connection.execute(
            "UPDATE schedules SET last_run=?, next_run=? WHERE id=?",
            (now.isoformat().replace("+00:00", "Z"), (now + timedelta(minutes=interval_minutes)).isoformat().replace("+00:00", "Z"), schedule_id),
        )
        connection.commit()
    finally:
        connection.close()

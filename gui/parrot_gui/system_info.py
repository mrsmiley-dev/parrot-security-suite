"""Read-only local system overview for the dashboard."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import storage


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def os_release() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in _read("/etc/os-release").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"')
    return values


def uptime_seconds() -> float:
    try:
        return float(_read("/proc/uptime").split()[0])
    except (ValueError, IndexError):
        return 0.0


def format_uptime(seconds: float) -> str:
    minutes = int(seconds // 60)
    days, minutes = divmod(minutes, 60 * 24)
    hours, minutes = divmod(minutes, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def cpu_info() -> dict[str, Any]:
    model = "unknown"
    for line in _read("/proc/cpuinfo").splitlines():
        if line.lower().startswith("model name"):
            model = line.split(":", 1)[1].strip()
            break
    try:
        load = os.getloadavg()
    except OSError:
        load = (0.0, 0.0, 0.0)
    return {"model": model, "cores": os.cpu_count() or 0, "load_1m": load[0], "load_5m": load[1], "load_15m": load[2]}


def memory_info() -> dict[str, Any]:
    values: dict[str, int] = {}
    for line in _read("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            values[parts[0].rstrip(":")] = int(parts[1]) * 1024
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    used = max(0, total - available)
    percent = (used / total * 100) if total else 0.0
    return {"total": total, "used": used, "available": available, "percent": percent}


def disk_info(path: str = "/") -> dict[str, Any]:
    usage = shutil.disk_usage(path)
    percent = (usage.used / usage.total * 100) if usage.total else 0.0
    return {"path": path, "total": usage.total, "used": usage.used, "free": usage.free, "percent": percent}


def network_interfaces() -> list[str]:
    try:
        return [name for _, name in socket.if_nameindex()]
    except OSError:
        return []


def firewall_state() -> dict[str, Any]:
    services = {}
    for service in ("ufw", "nftables", "firewalld"):
        try:
            completed = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True, timeout=5, check=False)
            services[service] = completed.stdout.strip() or "unknown"
        except (OSError, subprocess.TimeoutExpired):
            services[service] = "unavailable"
    active = any(state == "active" for state in services.values())
    return {"active": active, "services": services}


def risk_score(counts: dict[str, int]) -> tuple[int, str]:
    score = min(100, counts.get("CRITICAL", 0) * 25 + counts.get("HIGH", 0) * 15 + counts.get("MEDIUM", 0) * 7 + counts.get("LOW", 0) * 3)
    if score >= 76:
        label = "Critical"
    elif score >= 51:
        label = "High"
    elif score >= 21:
        label = "Moderate"
    else:
        label = "Low"
    return score, label


def _trend(items: list[dict[str, Any]]) -> tuple[list[str], list[int]]:
    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    labels = [day.strftime("%m-%d") for day in days]
    values = [0] * 7
    for item in items:
        try:
            day = datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")).date()
        except (ValueError, KeyError):
            continue
        if day in days:
            values[days.index(day)] += 1
    return labels, values


def security_summary() -> dict[str, Any]:
    scans = storage.list_scans(limit=200)
    alerts = storage.list_alerts()
    all_alerts = storage.list_alerts(include_acknowledged=True)
    schedules = storage.list_schedules()
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for alert in alerts:
        counts[alert["severity"]] = counts.get(alert["severity"], 0) + 1
    score, label = risk_score(counts)
    alert_labels, alert_values = _trend(all_alerts)
    scan_labels, scan_values = _trend(scans)
    return {
        "last_scan": scans[0] if scans else None,
        "recent_scans": scans[:5],
        "unacknowledged_alerts": len(alerts),
        "alert_counts": counts,
        "schedules_total": len(schedules),
        "schedules_enabled": sum(1 for item in schedules if item["enabled"]),
        "risk_score": score,
        "risk_label": label,
        "alert_trend": {"labels": alert_labels, "values": alert_values},
        "scan_trend": {"labels": scan_labels, "values": scan_values},
    }


def collect() -> dict[str, Any]:
    release = os_release()
    return {
        "hostname": socket.gethostname(),
        "user": os.environ.get("USER", "unknown"),
        "os": release.get("PRETTY_NAME", platform.system()),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "uptime_seconds": uptime_seconds(),
        "uptime": format_uptime(uptime_seconds()),
        "cpu": cpu_info(),
        "memory": memory_info(),
        "disk": disk_info(),
        "interfaces": network_interfaces(),
        "firewall": firewall_state(),
        "security": security_summary(),
    }


def human_bytes(value: float) -> str:
    number = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if number < 1024 or unit == "TiB":
            return f"{number:.1f} {unit}"
        number /= 1024
    return f"{number:.1f} TiB"

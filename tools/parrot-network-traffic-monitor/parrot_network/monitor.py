"""Snapshot and sampling orchestration."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .proc import (
    Connection,
    InterfaceStats,
    compute_rates,
    detect_alerts,
    map_processes,
    read_connections,
    read_interfaces,
)


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def snapshot(
    proc_root: str | Path = "/proc",
    *,
    include_process: bool = True,
    threshold_mbps: float = 100.0,
) -> dict[str, Any]:
    interfaces = read_interfaces(proc_root)
    connections = read_connections(proc_root)
    if include_process:
        map_processes(proc_root, connections)
    listeners = [connection.to_dict() for connection in connections if connection.is_listener]
    alerts = detect_alerts({}, connections, threshold_mbps=threshold_mbps)
    return {
        "timestamp": _timestamp(),
        "interfaces": [item.to_dict() for item in interfaces.values()],
        "connections": [item.to_dict() for item in connections],
        "listeners": listeners,
        "alerts": alerts,
        "metadata": {"proc_root": str(proc_root), "process_mapping": include_process, "read_only": True},
    }


def collect_sample(
    proc_root: str | Path,
    previous_interfaces: dict[str, InterfaceStats],
    elapsed: float,
    *,
    include_process: bool = True,
    threshold_mbps: float = 100.0,
    previous_listeners: set[tuple[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, InterfaceStats], set[tuple[str, int]]]:
    current_interfaces = read_interfaces(proc_root)
    rates = compute_rates(previous_interfaces, current_interfaces, elapsed)
    connections = read_connections(proc_root)
    if include_process:
        map_processes(proc_root, connections)
    listeners = {(connection.protocol, connection.local_port) for connection in connections if connection.is_listener}
    alerts = detect_alerts(rates, connections, threshold_mbps=threshold_mbps, previous_listeners=previous_listeners)
    sample = {
        "timestamp": _timestamp(),
        "elapsed_seconds": round(elapsed, 3),
        "interfaces": [item.to_dict() for item in current_interfaces.values()],
        "rates": rates,
        "connections": [item.to_dict() for item in connections],
        "listeners": [connection.to_dict() for connection in connections if connection.is_listener],
        "alerts": alerts,
    }
    return sample, current_interfaces, listeners


def connection_summary(connections: list[Connection]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for connection in connections:
        summary[connection.state] = summary.get(connection.state, 0) + 1
    return summary

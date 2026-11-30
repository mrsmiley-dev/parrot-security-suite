"""Text and JSON rendering for network snapshots and live samples."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
GREEN = "\033[38;5;42m"
YELLOW = "\033[38;5;220m"
RED = "\033[38;5;203m"
PURPLE = "\033[38;5;141m"
SEVERITY_COLORS = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN, "INFO": DIM}


def human_bytes(value: float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    number = float(value)
    for unit in units:
        if number < 1024 or unit == units[-1]:
            return f"{number:.1f} {unit}"
        number /= 1024
    return f"{number:.1f} TiB"


def human_rate(bytes_per_second: float) -> str:
    return human_bytes(bytes_per_second) + "/s"


def _paint(value: str, code: str, color: bool) -> str:
    return f"{code}{value}{RESET}" if color else value


def render_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_snapshot_text(data: dict[str, Any], *, color: bool = False) -> str:
    lines = [
        _paint("Parrot Network Traffic Monitor", BOLD + CYAN, color),
        f"Timestamp: {data['timestamp']}",
        "",
        _paint("Interfaces", BOLD, color),
    ]
    for interface in data["interfaces"]:
        lines.append(
            f"  {interface['name']:<12} RX {human_bytes(interface['rx_bytes']):>12}  TX {human_bytes(interface['tx_bytes']):>12}"
            f"  errors {interface['rx_errors'] + interface['tx_errors']}  drops {interface['rx_dropped'] + interface['tx_dropped']}"
        )
    lines.extend(["", _paint("Connections", BOLD, color)])
    for connection in data["connections"][:40]:
        process = f" {connection['process']}({connection['pid']})" if connection.get("process") else ""
        lines.append(
            f"  {connection['protocol']:<5} {connection['local_address']}:{connection['local_port']:<5} -> "
            f"{connection['remote_address']}:{connection['remote_port']:<5} {connection['state']:<12}{process}"
        )
    if len(data["connections"]) > 40:
        lines.append(f"  … and {len(data['connections']) - 40} more")
    lines.extend(["", _paint("Alerts", BOLD, color)])
    if not data["alerts"]:
        lines.append("  No alerts.")
    for alert in data["alerts"]:
        badge = _paint(f"[{alert['severity']}]", SEVERITY_COLORS.get(alert["severity"], DIM), color)
        lines.append(f"  {badge} {alert['id']} — {alert['title']}: {alert['detail']}")
    return "\n".join(lines)


def render_dashboard(sample: dict[str, Any], *, width: int = 88, color: bool = False) -> str:
    width = max(60, min(width, 120))
    lines = [
        _paint("╭" + "─" * (width - 2) + "╮", PURPLE, color),
        _paint("│", PURPLE, color) + _paint(f" PARROT NETWORK TRAFFIC MONITOR  v{__version__}".ljust(width - 2), BOLD + CYAN, color) + _paint("│", PURPLE, color),
        _paint("│", PURPLE, color) + f" {sample['timestamp']}  interval {sample.get('elapsed_seconds', 0):.1f}s".ljust(width - 2) + _paint("│", PURPLE, color),
        _paint("╰" + "─" * (width - 2) + "╯", PURPLE, color),
        "",
        _paint(" INTERFACE RATES", BOLD, color),
        f" {'NAME':<12} {'RX RATE':>14} {'TX RATE':>14} {'RX PPS':>10} {'TX PPS':>10} {'ERR':>6} {'DROP':>6}",
    ]
    rates = sample.get("rates", {})
    for interface in sample["interfaces"]:
        name = interface["name"]
        rate = rates.get(name, {})
        errors = int(rate.get("rx_errors_delta", 0) + rate.get("tx_errors_delta", 0))
        drops = int(rate.get("rx_dropped_delta", 0) + rate.get("tx_dropped_delta", 0))
        lines.append(
            f" {name:<12} {human_rate(rate.get('rx_bps', 0)):>14} {human_rate(rate.get('tx_bps', 0)):>14}"
            f" {rate.get('rx_pps', 0):>10.0f} {rate.get('tx_pps', 0):>10.0f} {errors:>6} {drops:>6}"
        )
    lines.extend(["", _paint(" ACTIVE CONNECTIONS", BOLD, color)])
    active = [item for item in sample["connections"] if item["state"] == "ESTABLISHED"]
    for connection in active[:12]:
        process = f" {connection['process']}({connection['pid']})" if connection.get("process") else ""
        line = f" {connection['protocol']:<5} {connection['local_address']}:{connection['local_port']} -> {connection['remote_address']}:{connection['remote_port']}{process}"
        lines.append(line[:width])
    if not active:
        lines.append(" No established connections.")
    elif len(active) > 12:
        lines.append(f" … and {len(active) - 12} more")
    lines.extend(["", _paint(" LISTENERS", BOLD, color)])
    listeners = sample.get("listeners", [])
    for listener in listeners[:10]:
        scope = "all interfaces" if listener["wildcard_listener"] else "restricted"
        process = f" {listener['process']}({listener['pid']})" if listener.get("process") else ""
        lines.append(f" {listener['protocol']:<5} {listener['local_address']}:{listener['local_port']:<6} {scope}{process}"[:width])
    if not listeners:
        lines.append(" No listeners detected.")
    lines.extend(["", _paint(" ALERTS", BOLD, color)])
    if not sample["alerts"]:
        lines.append(_paint(" No alerts.", GREEN, color))
    for alert in sample["alerts"][:8]:
        badge = _paint(f"[{alert['severity']}]", SEVERITY_COLORS.get(alert["severity"], DIM), color)
        lines.append(f" {badge} {alert['id']} — {alert['title']}: {alert['detail']}"[:width + 20])
    lines.extend(["", _paint(" q quit  •  read-only monitoring", DIM, color)])
    return "\n".join(lines)


def write_output(content: str, output: str | None) -> None:
    if not output or output == "-":
        print(content)
        return
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content + "\n", encoding="utf-8")

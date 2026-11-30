"""Report rendering for file integrity results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .core import CheckResult

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
GREEN = "\033[38;5;42m"
YELLOW = "\033[38;5;220m"
RED = "\033[38;5;203m"
PURPLE = "\033[38;5;141m"
SEVERITY_COLORS = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN, "INFO": DIM}


def _paint(value: str, code: str, color: bool) -> str:
    return f"{code}{value}{RESET}" if color else value


def render_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_check_text(result: CheckResult, *, color: bool = False) -> str:
    summary = result.summary()
    status = "CHANGES DETECTED" if result.changed else "NO CHANGES"
    lines = [
        _paint("Parrot File Integrity Monitor", BOLD + CYAN, color),
        f"Checked: {result.timestamp}",
        f"Baseline: {result.baseline_created}",
        f"Status: {_paint(status, RED if result.changed else GREEN, color)}",
        f"Scanned: {result.scanned} | Baseline entries: {result.baseline_entries}",
        f"Changes: {summary['TOTAL']} (added {summary['added']}, deleted {summary['deleted']}, modified {summary['modified']}, permission {summary['permission']}, symlink {summary['symlink']}, metadata {summary['metadata']})",
        "",
    ]
    if not result.changes:
        lines.append("No integrity changes detected.")
    for change in result.changes:
        badge = _paint(f"[{change.severity}]", SEVERITY_COLORS.get(change.severity, DIM), color)
        lines.append(f"{badge} {change.change_type.upper():<10} {change.path}")
        lines.append(f"    {change.detail}")
    if result.errors:
        lines.extend(["", "Errors:"])
        lines.extend(f"  - {error}" for error in result.errors)
    return "\n".join(lines)


def render_dashboard(result: CheckResult, *, width: int = 88, color: bool = False) -> str:
    width = max(60, min(width, 120))
    summary = result.summary()
    status = "CHANGES DETECTED" if result.changed else "NO CHANGES"
    lines = [
        _paint("╭" + "─" * (width - 2) + "╮", PURPLE, color),
        _paint("│", PURPLE, color) + _paint(" PARROT FILE INTEGRITY MONITOR".ljust(width - 2), BOLD + CYAN, color) + _paint("│", PURPLE, color),
        _paint("│", PURPLE, color) + f" {result.timestamp}  baseline {result.baseline_created}".ljust(width - 2)[:width] + _paint("│", PURPLE, color),
        _paint("╰" + "─" * (width - 2) + "╯", PURPLE, color),
        "",
        f" Status: {_paint(status, RED if result.changed else GREEN, color)}",
        f" Scanned: {result.scanned}  Baseline: {result.baseline_entries}  Changes: {summary['TOTAL']}",
        f" Added {summary['added']}  Deleted {summary['deleted']}  Modified {summary['modified']}  Permissions {summary['permission']}  Symlink {summary['symlink']}  Metadata {summary['metadata']}",
        "",
        _paint(" RECENT CHANGES", BOLD, color),
    ]
    if not result.changes:
        lines.append(_paint(" No integrity changes detected.", GREEN, color))
    for change in result.changes[:15]:
        badge = _paint(f"[{change.severity}]", SEVERITY_COLORS.get(change.severity, DIM), color)
        lines.append(f" {badge} {change.change_type.upper():<10} {change.path}"[:width + 20])
        lines.append(f"     {change.detail}"[:width + 20])
    if len(result.changes) > 15:
        lines.append(f" … and {len(result.changes) - 15} more")
    if result.errors:
        lines.extend(["", _paint(" ERRORS", BOLD, color)])
        lines.extend(f" {error}"[:width] for error in result.errors[:5])
    lines.extend(["", _paint(" q quit  •  baseline database is the only file written", DIM, color)])
    return "\n".join(lines)


def write_output(content: str, output: str | None) -> None:
    if not output or output == "-":
        print(content)
        return
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content + "\n", encoding="utf-8")

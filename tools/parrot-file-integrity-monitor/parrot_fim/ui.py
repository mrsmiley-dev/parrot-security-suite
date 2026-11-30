"""Interactive terminal dashboard for the file integrity monitor."""

from __future__ import annotations

import os
import re
import select as select_module
import shutil
import sys
import textwrap
import time
from pathlib import Path
from typing import TextIO

from .banner import render_banner
from .core import CheckResult, baseline_status, check_baseline, initialize_baseline, update_baseline
from .report import render_dashboard

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
PURPLE = "\033[38;5;141m"
GREEN = "\033[38;5;42m"
YELLOW = "\033[38;5;220m"
RED = "\033[38;5;203m"
WHITE = "\033[38;5;255m"
SEVERITY_COLORS = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN, "INFO": DIM}
ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")


def _visible_length(value: str) -> int:
    return len(ANSI_PATTERN.sub("", value))


class TerminalUI:
    def __init__(self, *, stdin: TextIO | None = None, stdout: TextIO | None = None, color: bool = True) -> None:
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.interactive = bool(self.stdin.isatty() and self.stdout.isatty())
        terminal = shutil.get_terminal_size((88, 24))
        self.width = max(60, min(terminal.columns, 120))
        self.height = terminal.lines
        encoding = getattr(self.stdout, "encoding", None) or "utf-8"
        self.unicode = "utf" in encoding.lower()
        self.color = bool(color and self.interactive and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb")

    def style(self, value: str, code: str) -> str:
        return f"{code}{value}{RESET}" if self.color else value

    def write(self, value: str = "", *, end: str = "\n") -> None:
        self.stdout.write(value + end)
        self.stdout.flush()

    def clear(self) -> None:
        if self.interactive:
            self.stdout.write("\033[2J\033[H")
            self.stdout.flush()

    def banner(self, version: str) -> None:
        self.write(render_banner(version, width=self.width, color=self.color, unicode=self.unicode, compact=self.height < 24))
        self.write()
        self.write(self.style("  Baseline database is the only file written  •  Ctrl+C to exit", DIM))
        self.write()

    def panel(self, title: str, body: str | list[str], *, accent: str = CYAN) -> None:
        if self.unicode:
            tl, tr, bl, br, h, v = "╭", "╮", "╰", "╯", "─", "│"
        else:
            tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
        inner = self.width - 4
        heading = f" {title} "
        self.write(self.style(tl + h + heading + h * max(0, self.width - 3 - len(heading)) + tr, accent))
        lines = body.splitlines() if isinstance(body, str) else body
        for line in lines or [""]:
            wrapped = [line] if "\033[" in line else (textwrap.wrap(line, width=inner, subsequent_indent="  ", replace_whitespace=False) or [""])
            for part in wrapped:
                self.write(f"{self.style(v, accent)} {part}{' ' * max(0, inner - _visible_length(part))} {self.style(v, accent)}")
        self.write(self.style(bl + h * (self.width - 2) + br, accent))

    def ask(self, label: str, default: str | None = None, *, required: bool = False) -> str:
        while True:
            suffix = f" [{default}]" if default else ""
            self.write(f"{self.style('?', CYAN)} {self.style(label, BOLD)}{self.style(suffix, DIM)} ", end="")
            line = self.stdin.readline()
            if line == "":
                raise EOFError
            value = line.rstrip("\r\n").strip()
            if value:
                return value
            if default is not None:
                return default
            if not required:
                return ""
            self.write(self.style("  Please enter a value.", YELLOW))

    def confirm(self, label: str, *, default: bool = False) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            self.write(f"{self.style('?', CYAN)} {label} {self.style(f'[{hint}]', DIM)} ", end="")
            line = self.stdin.readline()
            if line == "":
                raise EOFError
            value = line.rstrip("\r\n").strip().lower()
            if not value:
                return default
            if value in {"y", "yes"}:
                return True
            if value in {"n", "no"}:
                return False
            self.write(self.style("  Please answer yes or no.", YELLOW))

    def _read_key(self) -> str:
        if os.name == "nt":  # pragma: no cover
            import msvcrt
            char = msvcrt.getwch()
            if char in {"\x00", "\xe0"}:
                return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
            return {"\r": "enter", "\x03": "interrupt", "\x1b": "escape"}.get(char, char)
        import termios
        import tty
        descriptor = self.stdin.fileno()
        previous = termios.tcgetattr(descriptor)
        try:
            tty.setraw(descriptor, termios.TCSANOW)
            char = os.read(descriptor, 1).decode("utf-8", errors="ignore")
            if not char:
                return "escape"
            if char == "\x1b":
                sequence = char
                while len(sequence) < 3 and select_module.select([descriptor], [], [], 0.03)[0]:
                    sequence += os.read(descriptor, 1).decode("utf-8", errors="ignore")
                return {"\x1b[A": "up", "\x1bOA": "up", "\x1b[B": "down", "\x1bOB": "down"}.get(sequence, "escape")
            return {"\r": "enter", "\n": "enter", "\x03": "interrupt"}.get(char, char)
        finally:
            termios.tcsetattr(descriptor, termios.TCSADRAIN, previous)

    def _render_choices(self, title: str, options: list[tuple[str, str]], selected: int) -> None:
        self.write(self.style(title, BOLD + WHITE))
        self.write()
        label_width = min(34, max(len(label) for label, _ in options))
        for index, (label, description) in enumerate(options):
            marker = "❯" if self.unicode else ">"
            pointer = self.style(f" {marker} ", CYAN) if index == selected else "   "
            name = self.style(f"{label:<{label_width}}", BOLD if index == selected else WHITE)
            detail_width = max(12, self.width - label_width - 7)
            self.write(f"{pointer}{name}  {self.style(description[:detail_width], DIM)}")
        self.write()
        self.write(self.style(f"  ↑/↓ or 1–{len(options)} move   Enter select   q quit", DIM))

    def choose(self, title: str, options: list[tuple[str, str]], *, clear_screen: bool = True) -> int | None:
        if not options:
            return None
        if not self.interactive:
            self.write(self.style(title, BOLD))
            for index, (label, description) in enumerate(options, start=1):
                self.write(f"  {self.style(str(index), CYAN)}. {label} — {description}")
            while True:
                raw = self.ask("Select an option", required=True)
                try:
                    selected = int(raw) - 1
                except ValueError:
                    selected = -1
                if 0 <= selected < len(options):
                    return selected
                self.write(self.style(f"  Choose a number from 1 to {len(options)}.", YELLOW))
        if clear_screen:
            self.clear()
        selected = 0
        self.stdout.write("\033[?25l")
        self.stdout.flush()
        try:
            while True:
                self._render_choices(title, options, selected)
                key = self._read_key()
                if key == "up":
                    selected = (selected - 1) % len(options)
                elif key == "down":
                    selected = (selected + 1) % len(options)
                elif key == "enter":
                    return selected
                elif key in {"q", "Q", "escape", "interrupt"}:
                    if key == "interrupt":
                        raise KeyboardInterrupt
                    return None
                elif key.isdigit() and 1 <= int(key) <= len(options):
                    selected = int(key) - 1
                self.stdout.write(f"\033[{len(options) + 4}A")
                self.stdout.flush()
        finally:
            self.stdout.write("\033[?25h")
            self.stdout.flush()

    def pause(self, message: str = "Press Enter to continue") -> None:
        if self.interactive:
            self.ask(message)

    def show_result(self, result: CheckResult) -> None:
        summary = result.summary()
        status = self.style("CHANGES DETECTED", BOLD + RED) if result.changed else self.style("NO CHANGES", BOLD + GREEN)
        self.panel(
            "Integrity check complete",
            [
                status,
                f"Scanned: {result.scanned}  •  Baseline entries: {result.baseline_entries}",
                f"Changes: {summary['TOTAL']}",
                f"Added {summary['added']}  Deleted {summary['deleted']}  Modified {summary['modified']}",
                f"Permissions {summary['permission']}  Symlink {summary['symlink']}  Metadata {summary['metadata']}",
            ],
            accent=RED if result.changed else GREEN,
        )
        self.write()
        if result.changes:
            self.write(self.style("  CHANGES", BOLD + WHITE))
            self.write()
            for change in result.changes[:20]:
                badge = self.style(f"[{change.severity}]", SEVERITY_COLORS.get(change.severity, DIM))
                self.write(f"  {badge} {change.change_type.upper():<10} {change.path}")
                self.write(self.style(f"      {change.detail}", DIM))
            if len(result.changes) > 20:
                self.write(self.style(f"  … and {len(result.changes) - 20} more", DIM))
            self.write()
        if result.errors:
            self.panel("Errors", result.errors[:10], accent=RED)
            self.write()


def _init_flow(ui: TerminalUI) -> None:
    ui.clear()
    ui.panel("Initialize baseline", ["Hash watched files and store metadata in a SQLite baseline database.", "Only the baseline database is written; watched files are never modified."], accent=CYAN)
    ui.write()
    paths_raw = ui.ask("Paths to watch (comma-separated)", ".", required=True)
    database = ui.ask("Baseline database", ".parrot-fim.db", required=True)
    paths = [item.strip() for item in paths_raw.split(",") if item.strip()]
    force = False
    if Path(database).expanduser().exists():
        force = ui.confirm("Baseline exists. Overwrite it", default=False)
        if not force:
            return
    try:
        info = initialize_baseline(database, paths, force=force)
    except (ValueError, OSError) as exc:
        ui.panel("Initialization failed", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.panel("Baseline created", [f"Database: {info['database']}", f"Entries: {info['entries']}", f"Created: {info['created']}"] + info["errors"][:5], accent=GREEN)
    ui.write()
    ui.pause()


def _check_flow(ui: TerminalUI) -> None:
    ui.clear()
    database = ui.ask("Baseline database", ".parrot-fim.db", required=True)
    try:
        result = check_baseline(database)
    except (ValueError, OSError) as exc:
        ui.panel("Check failed", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.show_result(result)
    ui.pause()


def _update_flow(ui: TerminalUI) -> None:
    ui.clear()
    database = ui.ask("Baseline database", ".parrot-fim.db", required=True)
    ui.write()
    if not ui.confirm("Replace baseline with the current filesystem state", default=False):
        return
    try:
        info = update_baseline(database)
    except (ValueError, OSError) as exc:
        ui.panel("Update failed", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.panel("Baseline updated", [f"Database: {info['database']}", f"Entries: {info['entries']}", f"Updated: {info['updated']}"] + info["errors"][:5], accent=GREEN)
    ui.write()
    ui.pause()


def _status_flow(ui: TerminalUI) -> None:
    ui.clear()
    database = ui.ask("Baseline database", ".parrot-fim.db", required=True)
    try:
        info = baseline_status(database)
    except (ValueError, OSError) as exc:
        ui.panel("Status failed", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.panel(
        "Baseline status",
        [
            f"Database: {info['database']}",
            f"Initialized: {info['initialized']}",
            f"Created: {info['created'] or 'n/a'}",
            f"Updated: {info['updated'] or 'n/a'}",
            f"Algorithm: {info['algorithm'] or 'n/a'}",
            f"Entries: {info['entries']}",
            "Paths:",
            *[f"  {path}" for path in info["paths"]],
        ],
        accent=PURPLE,
    )
    ui.write()
    ui.pause()


def _watch_flow(ui: TerminalUI) -> None:
    import termios
    import tty

    ui.clear()
    ui.panel("Live integrity watch", ["Repeatedly compare the filesystem against the baseline.", "Press q to stop. Watched files are not modified."], accent=CYAN)
    ui.write()
    database = ui.ask("Baseline database", ".parrot-fim.db", required=True)
    interval_raw = ui.ask("Refresh interval in seconds", "5", required=True)
    duration_raw = ui.ask("Duration in seconds (0 = until q)", "0", required=True)
    try:
        interval = float(interval_raw)
        duration = float(duration_raw)
        if interval <= 0 or duration < 0:
            raise ValueError
    except ValueError:
        ui.panel("Invalid settings", "Interval must be positive; duration cannot be negative.", accent=RED)
        ui.write()
        ui.pause()
        return
    descriptor = ui.stdin.fileno()
    old_attributes = termios.tcgetattr(descriptor)
    started = time.monotonic()
    last_check = 0.0
    ui.clear()
    try:
        tty.setcbreak(descriptor, termios.TCSANOW)
        while True:
            if select_module.select([descriptor], [], [], 0)[0]:
                char = os.read(descriptor, 1).decode("utf-8", errors="ignore")
                if char.lower() == "q":
                    break
                if char == "\x03":
                    raise KeyboardInterrupt
            now = time.monotonic()
            if now - last_check >= interval:
                result = check_baseline(database)
                last_check = now
                ui.clear()
                ui.write(render_dashboard(result, width=ui.width, color=ui.color))
            if duration and now - started >= duration:
                break
            time.sleep(0.05)
    except (ValueError, OSError) as exc:
        ui.panel("Watch failed", str(exc), accent=RED)
    finally:
        termios.tcsetattr(descriptor, termios.TCSADRAIN, old_attributes)
    ui.write()
    ui.write(ui.style("  Live watch stopped.", GREEN))
    ui.pause()


def run_interactive(*, version: str, no_color: bool = False) -> int:
    ui = TerminalUI(color=not no_color)
    if not ui.interactive:
        print("error: the interactive UI requires a terminal. Use 'parrot-fim init', 'check', or 'watch'.", file=sys.stderr)
        return 2
    options = [
        ("Initialize baseline", "Hash files and create a baseline database"),
        ("Check integrity", "Compare current files against the baseline"),
        ("Update baseline", "Accept current state as the new baseline"),
        ("Live watch", "Repeat integrity checks on an interval"),
        ("Baseline status", "Inspect database metadata"),
        ("Exit", "Close Parrot"),
    ]
    try:
        while True:
            ui.clear()
            ui.banner(version)
            choice = ui.choose("What would you like to do?", options, clear_screen=False)
            if choice is None or choice == 5:
                ui.write()
                ui.write(ui.style("  Stay secure.", GREEN))
                return 0
            if choice == 0:
                _init_flow(ui)
            elif choice == 1:
                _check_flow(ui)
            elif choice == 2:
                _update_flow(ui)
            elif choice == 3:
                _watch_flow(ui)
            elif choice == 4:
                _status_flow(ui)
    except EOFError:
        ui.write()
        ui.write(ui.style("  Input closed. Goodbye.", DIM))
        return 0
    except KeyboardInterrupt:
        ui.write()
        ui.write(ui.style("  Interrupted. Goodbye.", YELLOW))
        return 130

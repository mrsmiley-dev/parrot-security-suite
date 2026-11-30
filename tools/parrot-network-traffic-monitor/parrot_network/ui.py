"""Interactive terminal dashboard for the network traffic monitor."""

from __future__ import annotations

import os
import select as select_module
import shutil
import sys
import textwrap
import time
from typing import TextIO

from .banner import render_banner
from .monitor import collect_sample, snapshot
from .proc import read_interfaces
from .report import human_bytes, render_dashboard

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
PURPLE = "\033[38;5;141m"
GREEN = "\033[38;5;42m"
YELLOW = "\033[38;5;220m"
RED = "\033[38;5;203m"
WHITE = "\033[38;5;255m"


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
        self.write(self.style("  Read-only monitoring  •  No packet injection  •  Ctrl+C to exit", DIM))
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
            wrapped = textwrap.wrap(line, width=inner, subsequent_indent="  ", replace_whitespace=False) or [""]
            for part in wrapped:
                self.write(f"{self.style(v, accent)} {part}{' ' * max(0, inner - len(part))} {self.style(v, accent)}")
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


def _live_monitor(ui: TerminalUI, *, interval: float, duration: float, threshold: float, include_process: bool) -> None:
    import termios
    import tty

    previous = read_interfaces()
    listeners = None
    descriptor = ui.stdin.fileno()
    old_attributes = termios.tcgetattr(descriptor)
    started = time.monotonic()
    last_sample = started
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
            if now - last_sample >= interval:
                sample, previous, listeners = collect_sample(
                    "/proc", previous, now - last_sample,
                    include_process=include_process, threshold_mbps=threshold, previous_listeners=listeners,
                )
                last_sample = now
                ui.clear()
                ui.write(render_dashboard(sample, width=ui.width, color=ui.color))
            if duration and now - started >= duration:
                break
            time.sleep(0.05)
    finally:
        termios.tcsetattr(descriptor, termios.TCSADRAIN, old_attributes)
    ui.write()
    ui.write(ui.style("  Live monitoring stopped.", GREEN))
    ui.pause()


def _monitor_flow(ui: TerminalUI) -> None:
    ui.clear()
    ui.panel("Live traffic monitor", ["Watch interface rates, established connections, listeners, and alerts.", "Press q to stop. Monitoring is read-only."], accent=CYAN)
    ui.write()
    interval_raw = ui.ask("Refresh interval in seconds", "1", required=True)
    duration_raw = ui.ask("Duration in seconds (0 = until q)", "0", required=True)
    threshold_raw = ui.ask("High-throughput alert threshold (Mbps)", "100", required=True)
    include_process = ui.confirm("Map connections to processes when permitted", default=True)
    try:
        interval = float(interval_raw)
        duration = float(duration_raw)
        threshold = float(threshold_raw)
        if interval <= 0 or duration < 0 or threshold <= 0:
            raise ValueError
    except ValueError:
        ui.panel("Invalid settings", "Interval and threshold must be positive; duration cannot be negative.", accent=RED)
        ui.write()
        ui.pause()
        return
    try:
        _live_monitor(ui, interval=interval, duration=duration, threshold=threshold, include_process=include_process)
    except (RuntimeError, OSError) as exc:
        ui.panel("Monitoring failed", str(exc), accent=RED)
        ui.write()
        ui.pause()


def _snapshot_flow(ui: TerminalUI, view: str) -> None:
    ui.clear()
    try:
        data = snapshot(include_process=True)
    except (RuntimeError, OSError) as exc:
        ui.panel("Snapshot failed", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    if view == "connections":
        lines = []
        for connection in data["connections"][:30]:
            process = f" {connection['process']}({connection['pid']})" if connection.get("process") else ""
            lines.append(f"{connection['protocol']} {connection['local_address']}:{connection['local_port']} -> {connection['remote_address']}:{connection['remote_port']} {connection['state']}{process}")
        ui.panel("Connections", lines or ["No connections detected."], accent=CYAN)
    elif view == "interfaces":
        lines = [f"{item['name']}: RX {human_bytes(item['rx_bytes'])}, TX {human_bytes(item['tx_bytes'])}, errors {item['rx_errors'] + item['tx_errors']}, drops {item['rx_dropped'] + item['tx_dropped']}" for item in data["interfaces"]]
        ui.panel("Interfaces", lines or ["No interfaces detected."], accent=CYAN)
    else:
        lines = [f"[{alert['severity']}] {alert['id']} — {alert['title']}: {alert['detail']}" for alert in data["alerts"]]
        ui.panel("Health alerts", lines or ["No alerts."], accent=GREEN if not lines else YELLOW)
    ui.write()
    ui.pause()


def run_interactive(*, catalog: str, version: str, no_color: bool = False) -> int:
    ui = TerminalUI(color=not no_color)
    if not ui.interactive:
        print("error: the interactive UI requires a terminal. Use 'parrot-network snapshot' or 'parrot-network monitor'.", file=sys.stderr)
        return 2
    options = [
        ("Live traffic monitor", "Real-time rates, connections, and alerts"),
        ("Connection snapshot", "Current TCP/UDP sockets and processes"),
        ("Interface snapshot", "Counters, errors, and drops"),
        ("Health alerts", "Exposure and interface health checks"),
        ("Check catalog", "View monitoring checks"),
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
                _monitor_flow(ui)
            elif choice == 1:
                _snapshot_flow(ui, "connections")
            elif choice == 2:
                _snapshot_flow(ui, "interfaces")
            elif choice == 3:
                _snapshot_flow(ui, "alerts")
            elif choice == 4:
                ui.clear()
                ui.panel("Check catalog", catalog, accent=PURPLE)
                ui.write()
                ui.pause()
    except EOFError:
        ui.write()
        ui.write(ui.style("  Input closed. Goodbye.", DIM))
        return 0
    except KeyboardInterrupt:
        ui.write()
        ui.write(ui.style("  Interrupted. Goodbye.", YELLOW))
        return 130

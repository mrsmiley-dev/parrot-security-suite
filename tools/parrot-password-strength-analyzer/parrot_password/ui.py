"""Interactive terminal dashboard for the password analyzer."""

from __future__ import annotations

import getpass
import os
import re
import select as select_module
import shutil
import sys
import textwrap
from typing import TextIO

from .analyzer import Analysis, Policy, Severity, analyze_password
from .banner import render_banner
from .generator import generate_passphrase, generate_password

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
PURPLE = "\033[38;5;141m"
GREEN = "\033[38;5;42m"
YELLOW = "\033[38;5;220m"
RED = "\033[38;5;203m"
WHITE = "\033[38;5;255m"
SEVERITY_STYLES = {
    Severity.CRITICAL: RED,
    Severity.HIGH: "\033[38;5;208m",
    Severity.MEDIUM: YELLOW,
    Severity.LOW: CYAN,
    Severity.INFO: DIM,
}
SCORE_COLORS = (RED, RED, YELLOW, GREEN, GREEN)
ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")


def _visible_length(value: str) -> int:
    return len(ANSI_PATTERN.sub("", value))


class TerminalUI:
    def __init__(self, *, stdin: TextIO | None = None, stdout: TextIO | None = None, color: bool = True) -> None:
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.interactive = bool(self.stdin.isatty() and self.stdout.isatty())
        terminal = shutil.get_terminal_size((88, 24))
        self.width = max(52, min(terminal.columns, 108))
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
        self.write(self.style("  Passwords are analyzed locally and never stored  •  Ctrl+C to exit", DIM))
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
            detail = self.style(description[:detail_width], DIM)
            self.write(f"{pointer}{name}  {detail}")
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

    def show_analysis(self, analysis: Analysis) -> None:
        meter = "█" * (analysis.score + 1) + "░" * (4 - analysis.score)
        score_line = self.style(f"{analysis.score}/4  {analysis.label}  [{meter}]", BOLD + SCORE_COLORS[analysis.score])
        self.panel(
            "Analysis complete",
            [
                score_line,
                f"Estimated entropy: {analysis.entropy_bits:.1f} bits",
                f"Length: {analysis.length}  •  Unique characters: {analysis.unique_characters}",
                f"Policy: {'PASS' if analysis.policy_passed else 'FAIL'}",
            ],
            accent=SCORE_COLORS[analysis.score],
        )
        self.write()
        if analysis.policy_violations:
            self.panel("Policy violations", analysis.policy_violations, accent=RED)
            self.write()
        if analysis.findings:
            self.write(self.style("  FINDINGS", BOLD + WHITE))
            self.write()
            for finding in analysis.findings:
                badge = self.style(f"[{finding.severity.label}]", SEVERITY_STYLES[finding.severity])
                self.write(f"  {badge} {self.style(finding.id, CYAN)} — {finding.title}")
                self.write(self.style(f"      {finding.recommendation}", DIM))
            self.write()
        self.panel("Recommendations", analysis.recommendations, accent=GREEN)
        self.write()
        self.panel("Estimated cracking time", [f"{name}: {value}" for name, value in analysis.crack_times.items()], accent=PURPLE)

    def show_secret(self, value: str, mode: str, entropy: float) -> None:
        self.panel(
            f"Generated {mode}",
            [
                value,
                "",
                f"Estimated entropy: {entropy:.1f} bits",
                "Copy it into a password manager now. This tool does not store it.",
            ],
            accent=GREEN,
        )


def _analyze_flow(ui: TerminalUI) -> None:
    ui.clear()
    ui.panel("Analyze password", ["Enter a password to analyze locally. Input is hidden and never stored.", "You can optionally supply personal terms to avoid, such as a username or site name."], accent=CYAN)
    ui.write()
    password = getpass.getpass("  Password: ")
    if not password:
        ui.panel("No password entered", "Analysis was cancelled.", accent=YELLOW)
        ui.write()
        ui.pause()
        return
    avoid_raw = ui.ask("Personal/contextual terms to avoid (comma-separated, optional)")
    avoid_terms = tuple(term.strip() for term in avoid_raw.split(",") if term.strip())
    min_length_raw = ui.ask("Minimum policy length", "12", required=True)
    try:
        min_length = int(min_length_raw)
        if min_length < 1:
            raise ValueError
    except ValueError:
        ui.panel("Invalid minimum length", "Enter a positive integer.", accent=RED)
        ui.write()
        ui.pause()
        return
    analysis = analyze_password(password, Policy(min_length=min_length, avoid_terms=avoid_terms))
    ui.write()
    ui.show_analysis(analysis)
    ui.write()
    ui.pause()


def _passphrase_flow(ui: TerminalUI) -> None:
    ui.clear()
    ui.panel("Generate passphrase", ["Create a random multi-word passphrase using a cryptographically secure generator."], accent=GREEN)
    ui.write()
    words_raw = ui.ask("Number of words", "6", required=True)
    separator = ui.ask("Separator", "-")
    try:
        words = int(words_raw)
    except ValueError:
        ui.panel("Invalid word count", "Enter a number from 3 to 20.", accent=RED)
        ui.write()
        ui.pause()
        return
    capitalize = ui.confirm("Capitalize words", default=False)
    add_number = ui.confirm("Append a random number", default=False)
    add_symbol = ui.confirm("Append a random symbol", default=False)
    try:
        secret = generate_passphrase(words, separator, capitalize=capitalize, add_number=add_number, add_symbol=add_symbol)
    except ValueError as exc:
        ui.panel("Could not generate passphrase", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.show_secret(secret.value, secret.mode, secret.entropy_bits)
    ui.write()
    ui.pause("Press Enter to clear the secret from the screen")
    ui.clear()


def _password_flow(ui: TerminalUI) -> None:
    ui.clear()
    ui.panel("Generate password", ["Create a random password with selected character classes."], accent=GREEN)
    ui.write()
    length_raw = ui.ask("Length", "20", required=True)
    try:
        length = int(length_raw)
    except ValueError:
        ui.panel("Invalid length", "Enter a number from 8 to 256.", accent=RED)
        ui.write()
        ui.pause()
        return
    use_upper = ui.confirm("Include uppercase", default=True)
    use_lower = ui.confirm("Include lowercase", default=True)
    use_digits = ui.confirm("Include digits", default=True)
    use_symbols = ui.confirm("Include symbols", default=True)
    avoid_ambiguous = ui.confirm("Avoid ambiguous characters", default=False)
    try:
        secret = generate_password(length, use_lower=use_lower, use_upper=use_upper, use_digits=use_digits, use_symbols=use_symbols, avoid_ambiguous=avoid_ambiguous)
    except ValueError as exc:
        ui.panel("Could not generate password", str(exc), accent=RED)
        ui.write()
        ui.pause()
        return
    ui.write()
    ui.show_secret(secret.value, secret.mode, secret.entropy_bits)
    ui.write()
    ui.pause("Press Enter to clear the secret from the screen")
    ui.clear()


def run_interactive(*, catalog: str, version: str, no_color: bool = False) -> int:
    ui = TerminalUI(color=not no_color)
    if not ui.interactive:
        print("error: the interactive UI requires a terminal. Use 'parrot-password analyze --stdin' or 'parrot-password generate'.", file=sys.stderr)
        return 2
    options = [
        ("Analyze password", "Hidden local strength analysis"),
        ("Generate passphrase", "Random multi-word secret"),
        ("Generate password", "Random character-based secret"),
        ("Check catalog", "View analysis checks"),
        ("Exit", "Close Parrot"),
    ]
    try:
        while True:
            ui.clear()
            ui.banner(version)
            choice = ui.choose("What would you like to do?", options, clear_screen=False)
            if choice is None or choice == 4:
                ui.write()
                ui.write(ui.style("  Stay secure.", GREEN))
                return 0
            if choice == 0:
                _analyze_flow(ui)
            elif choice == 1:
                _passphrase_flow(ui)
            elif choice == 2:
                _password_flow(ui)
            elif choice == 3:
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

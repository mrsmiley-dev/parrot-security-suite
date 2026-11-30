"""Terminal banner rendering."""

from __future__ import annotations

import shutil

from . import __version__

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[38;5;44m"
BLUE = "\033[38;5;75m"
PURPLE = "\033[38;5;141m"
WHITE = "\033[38;5;255m"

WORDMARK = (
    "██████╗  █████╗ ██████╗ ██████╗  ██████╗ ████████╗",
    "██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔═══██╗╚══██╔══╝",
    "██████╔╝███████║██████╔╝██████╔╝██║   ██║   ██║",
    "██╔═══╝ ██╔══██║██╔══██╗██╔══██╗██║   ██║   ██║",
    "██║     ██║  ██║██║  ██║██║  ██║╚██████╔╝   ██║",
    "╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝    ╚═╝",
)
ART_COLORS = (CYAN, BLUE, PURPLE, PURPLE, BLUE, CYAN)


def _paint(value: str, code: str, color: bool) -> str:
    return f"{code}{value}{RESET}" if color else value


def render_banner(
    version: str = __version__,
    *,
    subtitle: str = "FILE INTEGRITY MONITOR",
    width: int | None = None,
    color: bool = False,
    unicode: bool = True,
    compact: bool = False,
) -> str:
    terminal_width = width if width is not None else shutil.get_terminal_size((88, 24)).columns
    panel_width = max(44, min(terminal_width, 108))
    art_width = max(len(line) for line in WORDMARK)
    use_wordmark = unicode and not compact and panel_width >= art_width + 4
    if unicode:
        tl, tr, bl, br, h, v = "╭", "╮", "╰", "╯", "─", "│"
    else:
        tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
    inner = panel_width - 4
    rows: list[tuple[str, str]] = []
    if use_wordmark:
        rows.extend((line.center(inner), code) for line, code in zip(WORDMARK, ART_COLORS, strict=True))
        rows.append(("", DIM))
        rows.append((f"{subtitle:<{inner - len('v' + version)}}v{version}", WHITE))
    else:
        rows.append(("PARROT".center(inner), BOLD + CYAN))
        rows.append((f"{subtitle.title():<{inner - len('v' + version)}}v{version}", WHITE))
    rows.append(("BASELINE HASHING AND CHANGE DETECTION".center(inner), DIM))
    lines = [_paint(tl + h * (panel_width - 2) + tr, PURPLE, color)]
    for content, code in rows:
        body = f" {content}{' ' * max(0, inner - len(content))} "
        lines.append(_paint(v, PURPLE, color) + _paint(body, code, color) + _paint(v, PURPLE, color))
    lines.append(_paint(bl + h * (panel_width - 2) + br, PURPLE, color))
    return "\n".join(lines)

"""Command-line interface for Parrot File Integrity Monitor."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time

from . import __version__
from .banner import render_banner
from .core import (
    DEFAULT_EXCLUDES,
    baseline_status,
    check_baseline,
    initialize_baseline,
    update_baseline,
)
from .report import render_check_text, render_dashboard, render_json, write_output
from .ui import run_interactive

CHECK_CATALOG = """ADDED       New path not present in baseline (MEDIUM)
DELETED     Baseline path is missing (HIGH)
MODIFIED    File content hash or type changed (HIGH)
PERMISSION  Mode, UID, or GID changed (MEDIUM)
SYMLINK     Symlink target changed (HIGH)
METADATA    Modification time or unhashed size changed (LOW)

Baseline storage:
  SQLite database containing path metadata and content hashes.
  The database is the only file written by the tool.
"""


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def _nonnegative_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("cannot be negative")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="parrot-fim",
        description="Local file integrity monitoring with baseline hashing and change detection.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=False, metavar="{init,check,update,watch,status,ui,banner,checks}")

    init = subparsers.add_parser("init", help="create a baseline database")
    init.add_argument("paths", nargs="*", default=["."], help="files or directories to watch (default: .)")
    init.add_argument("--database", default=".parrot-fim.db")
    init.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    init.add_argument("--algorithm", default="sha256")
    init.add_argument("--max-file-size", type=_positive_int, default=100 * 1024 * 1024)
    init.add_argument("--follow-symlinks", action="store_true")
    init.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    init.add_argument("--format", choices=("text", "json"), default="text")
    init.add_argument("--output", metavar="FILE")

    check = subparsers.add_parser("check", help="compare current files against the baseline")
    check.add_argument("--database", default=".parrot-fim.db")
    check.add_argument("--format", choices=("text", "json"), default="text")
    check.add_argument("--output", metavar="FILE")
    check.add_argument("--no-color", action="store_true")

    update = subparsers.add_parser("update", help="replace the baseline with the current state")
    update.add_argument("--database", default=".parrot-fim.db")
    update.add_argument("--format", choices=("text", "json"), default="text")
    update.add_argument("--output", metavar="FILE")

    watch = subparsers.add_parser("watch", help="repeat integrity checks on an interval")
    watch.add_argument("--database", default=".parrot-fim.db")
    watch.add_argument("--interval", type=_positive_float, default=5.0)
    watch.add_argument("--duration", type=_nonnegative_float, default=0.0)
    watch.add_argument("--format", choices=("text", "json"), default="text")
    watch.add_argument("--no-color", action="store_true")

    status = subparsers.add_parser("status", help="show baseline metadata")
    status.add_argument("--database", default=".parrot-fim.db")
    status.add_argument("--format", choices=("text", "json"), default="text")
    status.add_argument("--output", metavar="FILE")

    ui = subparsers.add_parser("ui", help="open the interactive dashboard")
    ui.add_argument("--no-color", action="store_true")
    banner = subparsers.add_parser("banner", help="print the banner and version")
    banner.add_argument("--no-color", action="store_true")
    banner.add_argument("--compact", action="store_true")
    subparsers.add_parser("checks", help="list the change catalog")
    return parser


def _watch(args: argparse.Namespace) -> int:
    started = time.monotonic()
    last_check = 0.0
    color = not args.no_color and sys.stdout.isatty() and args.format == "text"
    while True:
        now = time.monotonic()
        if now - last_check >= args.interval:
            result = check_baseline(args.database)
            last_check = now
            if args.format == "json":
                print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
            else:
                if sys.stdout.isatty():
                    sys.stdout.write("\033[2J\033[H")
                print(render_dashboard(result, width=shutil.get_terminal_size((88, 24)).columns, color=color), flush=True)
        if args.duration and time.monotonic() - started >= args.duration:
            break
        time.sleep(0.05)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return run_interactive(version=__version__)
        parser.print_help()
        return 0
    if args.command == "ui":
        return run_interactive(version=__version__, no_color=args.no_color)
    if args.command == "checks":
        print(CHECK_CATALOG.rstrip())
        return 0
    if args.command == "banner":
        terminal = shutil.get_terminal_size((88, 24))
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        print(render_banner(__version__, width=terminal.columns, color=not args.no_color and sys.stdout.isatty(), unicode="utf" in encoding.lower(), compact=args.compact))
        return 0

    try:
        if args.command == "init":
            info = initialize_baseline(
                args.database,
                args.paths,
                excludes=tuple(DEFAULT_EXCLUDES) + tuple(args.exclude),
                algorithm=args.algorithm,
                max_file_size=args.max_file_size,
                follow_symlinks=args.follow_symlinks,
                force=args.force,
            )
            content = render_json(info) if args.format == "json" else f"Baseline created: {info['database']}\nEntries: {info['entries']}\nCreated: {info['created']}"
            write_output(content, args.output)
            return 0
        if args.command == "check":
            result = check_baseline(args.database)
            content = render_json(result.to_dict()) if args.format == "json" else render_check_text(result, color=not args.no_color and sys.stdout.isatty() and not args.output)
            write_output(content, args.output)
            if result.errors:
                return 2
            return 1 if result.changed else 0
        if args.command == "update":
            info = update_baseline(args.database)
            content = render_json(info) if args.format == "json" else f"Baseline updated: {info['database']}\nEntries: {info['entries']}\nUpdated: {info['updated']}"
            write_output(content, args.output)
            return 0
        if args.command == "watch":
            return _watch(args)
        if args.command == "status":
            info = baseline_status(args.database)
            if args.format == "json":
                content = render_json(info)
            else:
                content = "\n".join(
                    [
                        f"Database: {info['database']}",
                        f"Initialized: {info['initialized']}",
                        f"Created: {info['created'] or 'n/a'}",
                        f"Updated: {info['updated'] or 'n/a'}",
                        f"Algorithm: {info['algorithm'] or 'n/a'}",
                        f"Entries: {info['entries']}",
                        "Paths:",
                        *[f"  {path}" for path in info["paths"]],
                    ]
                )
            write_output(content, args.output)
            return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

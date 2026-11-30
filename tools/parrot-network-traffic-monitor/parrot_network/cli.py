"""Command-line interface for Parrot Network Traffic Monitor."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time

from . import __version__
from .banner import render_banner
from .monitor import collect_sample, snapshot
from .proc import read_connections, read_interfaces
from .report import render_dashboard, render_json, render_snapshot_text, write_output
from .ui import run_interactive

CHECK_CATALOG = """NET-001  High interface throughput
NET-002  Interface error deltas
NET-003  Packet drop deltas
NET-004  Risky services listening on all interfaces
NET-005  New listening ports
NET-006  Plaintext protocol connections

Data sources:
  /proc/net/dev, /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, /proc/net/udp6
  Optional process mapping through /proc/<pid>/fd when permitted.

The monitor is read-only. It does not capture packet payloads, enable
promiscuous mode, inject traffic, or scan remote hosts.
"""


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
        prog="parrot-network",
        description="Read-only local network traffic and connection monitoring for Linux.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=False, metavar="{snapshot,monitor,connections,interfaces,ui,banner,checks}")

    def add_proc_options(command: argparse.ArgumentParser) -> None:
        command.add_argument("--proc-root", default="/proc", help="alternate /proc root for containers or testing")
        command.add_argument("--no-process", action="store_true", help="skip process ownership mapping")

    snap = subparsers.add_parser("snapshot", help="capture a one-time network snapshot")
    add_proc_options(snap)
    snap.add_argument("--threshold-mbps", type=_positive_float, default=100.0)
    snap.add_argument("--format", choices=("text", "json"), default="text")
    snap.add_argument("--output", metavar="FILE")
    snap.add_argument("--no-color", action="store_true")

    monitor = subparsers.add_parser("monitor", help="refresh live interface rates and connection state")
    add_proc_options(monitor)
    monitor.add_argument("--interval", type=_positive_float, default=1.0)
    monitor.add_argument("--duration", type=_nonnegative_float, default=0.0, help="seconds to run; 0 runs until Ctrl+C")
    monitor.add_argument("--threshold-mbps", type=_positive_float, default=100.0)
    monitor.add_argument("--format", choices=("text", "json"), default="text")
    monitor.add_argument("--no-color", action="store_true")

    connections = subparsers.add_parser("connections", help="list current TCP/UDP connections")
    add_proc_options(connections)
    connections.add_argument("--state", help="filter by state, e.g. ESTABLISHED or LISTEN")
    connections.add_argument("--listening", action="store_true", help="show only listeners")
    connections.add_argument("--format", choices=("text", "json"), default="text")
    connections.add_argument("--output", metavar="FILE")

    interfaces = subparsers.add_parser("interfaces", help="list interface counters")
    add_proc_options(interfaces)
    interfaces.add_argument("--format", choices=("text", "json"), default="text")
    interfaces.add_argument("--output", metavar="FILE")

    ui = subparsers.add_parser("ui", help="open the interactive dashboard")
    ui.add_argument("--no-color", action="store_true")
    banner = subparsers.add_parser("banner", help="print the banner and version")
    banner.add_argument("--no-color", action="store_true")
    banner.add_argument("--compact", action="store_true")
    subparsers.add_parser("checks", help="list the monitoring check catalog")
    return parser


def _monitor(args: argparse.Namespace) -> int:
    previous = read_interfaces(args.proc_root)
    listeners = None
    overall_start = time.monotonic()
    last_sample = overall_start
    color = not args.no_color and sys.stdout.isatty() and args.format == "text"
    while True:
        time.sleep(args.interval)
        now = time.monotonic()
        sample, previous, listeners = collect_sample(
            args.proc_root,
            previous,
            now - last_sample,
            include_process=not args.no_process,
            threshold_mbps=args.threshold_mbps,
            previous_listeners=listeners,
        )
        last_sample = now
        if args.format == "json":
            print(json.dumps(sample, ensure_ascii=False), flush=True)
        else:
            if sys.stdout.isatty():
                sys.stdout.write("\033[2J\033[H")
            print(render_dashboard(sample, width=shutil.get_terminal_size((88, 24)).columns, color=color), flush=True)
        if args.duration and time.monotonic() - overall_start >= args.duration:
            break
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return run_interactive(catalog=CHECK_CATALOG, version=__version__)
        parser.print_help()
        return 0
    if args.command == "ui":
        return run_interactive(catalog=CHECK_CATALOG, version=__version__, no_color=args.no_color)
    if args.command == "checks":
        print(CHECK_CATALOG.rstrip())
        return 0
    if args.command == "banner":
        terminal = shutil.get_terminal_size((88, 24))
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        print(render_banner(__version__, width=terminal.columns, color=not args.no_color and sys.stdout.isatty(), unicode="utf" in encoding.lower(), compact=args.compact))
        return 0

    try:
        if args.command == "snapshot":
            data = snapshot(args.proc_root, include_process=not args.no_process, threshold_mbps=args.threshold_mbps)
            content = render_json(data) if args.format == "json" else render_snapshot_text(data, color=not args.no_color and sys.stdout.isatty() and not args.output)
            write_output(content, args.output)
            return 0
        if args.command == "monitor":
            return _monitor(args)
        if args.command == "connections":
            connections = read_connections(args.proc_root)
            if not args.no_process:
                from .proc import map_processes
                map_processes(args.proc_root, connections)
            if args.listening:
                connections = [item for item in connections if item.is_listener]
            if args.state:
                connections = [item for item in connections if item.state.upper() == args.state.upper()]
            data = [item.to_dict() for item in connections]
            if args.format == "json":
                content = render_json(data)
            else:
                content = "\n".join(
                    f"{item['protocol']:<5} {item['local_address']}:{item['local_port']:<5} -> {item['remote_address']}:{item['remote_port']:<5} {item['state']:<12} {item['process']}({item['pid']})"
                    for item in data
                ) or "No matching connections."
            write_output(content, args.output)
            return 0
        if args.command == "interfaces":
            interfaces = read_interfaces(args.proc_root)
            data = [item.to_dict() for item in interfaces.values()]
            if args.format == "json":
                content = render_json(data)
            else:
                content = "\n".join(f"{item['name']:<12} RX {item['rx_bytes']} bytes  TX {item['tx_bytes']} bytes" for item in data) or "No interfaces."
            write_output(content, args.output)
            return 0
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

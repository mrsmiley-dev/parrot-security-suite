"""Command-line interface for Parrot Password Strength Analyzer."""

from __future__ import annotations

import argparse
import getpass
import shutil
import sys

from . import __version__
from .analyzer import Policy, analyze_password
from .banner import render_banner
from .generator import generate_passphrase, generate_password
from .report import render_analysis_markdown, render_analysis_text, render_json, write_output
from .ui import run_interactive

CHECK_CATALOG = """PWD-001  Common-password and leetspeak normalization check
PWD-002  Personal/contextual term check
PWD-003  Length assessment
PWD-004  Repeated-character runs
PWD-005  Repeated multi-character patterns
PWD-006  Alphabetical/numeric sequences
PWD-007  Keyboard-row patterns
PWD-008  Year-like patterns
PWD-009  Character-class diversity
PWD-010  Low character diversity

Generation:
  Cryptographically secure passphrases and passwords using secrets.
  No generated or analyzed secret is stored by the tool.
"""


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="parrot-password",
        description="Local-first password strength analysis and secure secret generation.",
        epilog="Never pass real passwords as command-line arguments; use hidden input or --stdin.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=False, metavar="{analyze,generate,ui,banner,checks}")

    analyze = subparsers.add_parser("analyze", help="analyze a password without storing it")
    analyze.add_argument("--stdin", action="store_true", help="read one password line from standard input")
    analyze.add_argument("--min-length", type=_positive_int, default=12)
    analyze.add_argument("--require-lower", action="store_true")
    analyze.add_argument("--require-upper", action="store_true")
    analyze.add_argument("--require-digit", action="store_true")
    analyze.add_argument("--require-symbol", action="store_true")
    analyze.add_argument("--avoid", action="append", default=[], metavar="TERM", help="personal/contextual term to avoid; may be repeated")
    analyze.add_argument("--min-score", type=int, choices=range(5), default=2, help="exit 1 below this score (default: 2)")
    analyze.add_argument("--fail-policy", action="store_true", help="also exit 1 when policy checks fail")
    analyze.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    analyze.add_argument("--output", metavar="FILE")
    analyze.add_argument("--no-color", action="store_true")

    generate = subparsers.add_parser("generate", help="generate a secure password or passphrase")
    generate.add_argument("--mode", choices=("passphrase", "password"), default="passphrase")
    generate.add_argument("--words", type=_positive_int, default=6)
    generate.add_argument("--length", type=_positive_int, default=20)
    generate.add_argument("--separator", default="-")
    generate.add_argument("--capitalize", action="store_true")
    generate.add_argument("--add-number", action="store_true")
    generate.add_argument("--add-symbol", action="store_true")
    generate.add_argument("--no-upper", action="store_true")
    generate.add_argument("--no-lower", action="store_true")
    generate.add_argument("--no-digits", action="store_true")
    generate.add_argument("--no-symbols", action="store_true")
    generate.add_argument("--avoid-ambiguous", action="store_true")
    generate.add_argument("--count", type=_positive_int, default=1)
    generate.add_argument("--format", choices=("text", "json"), default="text")
    generate.add_argument("--output", metavar="FILE")

    ui = subparsers.add_parser("ui", help="open the interactive dashboard")
    ui.add_argument("--no-color", action="store_true")
    banner = subparsers.add_parser("banner", help="print the banner and version")
    banner.add_argument("--no-color", action="store_true")
    banner.add_argument("--compact", action="store_true")
    subparsers.add_parser("checks", help="list the check catalog")
    return parser


def _read_password(args: argparse.Namespace) -> str:
    if args.stdin or not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            raise ValueError("No password was provided on standard input.")
        return line.rstrip("\r\n")
    return getpass.getpass("Password: ")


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
        if args.command == "analyze":
            password = _read_password(args)
            policy = Policy(
                min_length=args.min_length,
                require_lower=args.require_lower,
                require_upper=args.require_upper,
                require_digit=args.require_digit,
                require_symbol=args.require_symbol,
                avoid_terms=tuple(args.avoid),
            )
            analysis = analyze_password(password, policy)
            if args.format == "json":
                content = render_json(analysis.to_dict())
            elif args.format == "markdown":
                content = render_analysis_markdown(analysis)
            else:
                content = render_analysis_text(analysis, color=not args.no_color and sys.stdout.isatty() and not args.output)
            write_output(content, args.output)
            failed = analysis.score < args.min_score or (args.fail_policy and not analysis.policy_passed)
            return 1 if failed else 0

        if args.command == "generate":
            if args.count > 20:
                raise ValueError("--count is limited to 20")
            secrets = []
            for _ in range(args.count):
                if args.mode == "passphrase":
                    secrets.append(generate_passphrase(args.words, args.separator, capitalize=args.capitalize, add_number=args.add_number, add_symbol=args.add_symbol))
                else:
                    secrets.append(generate_password(args.length, use_lower=not args.no_lower, use_upper=not args.no_upper, use_digits=not args.no_digits, use_symbols=not args.no_symbols, avoid_ambiguous=args.avoid_ambiguous))
            if args.format == "json":
                content = render_json([item.to_dict() for item in secrets])
            else:
                content = "\n".join(item.value for item in secrets)
            write_output(content, args.output)
            return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
